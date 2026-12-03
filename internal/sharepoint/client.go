// Package sharepoint reads self-hosted SharePoint sites through the REST API
// (/_api) so the scanner can inspect their files like SMB shares.
//
// Each SharePoint site (web) is one "share", named by its server-relative URL
// ("/" for the root web, "/sites/hr" for a site collection). Paths inside a
// share are web-relative URL paths: a document library's root folder is the
// first segment ("Felles/Rutiner/vpn.txt"), and an earlier file version uses
// SharePoint's own history URL ("_vti_history/512/Felles/Rutiner/vpn.txt").
// Host plus share plus path is therefore always the file's real URL.
package sharepoint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"snablr/internal/smb"
)

// ErrFileTooLarge marks a file above the read limit. It wraps the SMB error so
// the scanner treats both the same.
var ErrFileTooLarge = smb.ErrFileTooLarge

// DefaultMaxVersions is the number of earlier versions read per file.
const DefaultMaxVersions = 5

// itemPageSize is the number of list items requested per page. Paging by ID
// stays below the list view threshold of large libraries.
var itemPageSize = 1000

// libraryTemplates are the list templates that hold documents: document
// library, picture library, site pages, My Site documents, asset library.
var libraryTemplates = map[int]bool{101: true, 109: true, 119: true, 700: true, 851: true}

// Options configure a client.
type Options struct {
	// Sites are the site URLs to read; every site must share the origin the
	// client connects to. Subsites are found from them.
	Sites []string
	// MaxVersions is the number of earlier versions read per file; zero
	// reads none.
	MaxVersions int
	// UserAgent replaces Go's default User-Agent when set.
	UserAgent string
	// Transport replaces the HTTP transport (tests).
	Transport http.RoundTripper
	// Dial replaces the dialer, for example to resolve names through the
	// domain controller (NewDialer).
	Dial DialFunc
	// Tokens, when set, authenticates every request with an Entra ID
	// access token (SharePoint Online) instead of the Auth passed to
	// ConnectWithAuth.
	Tokens TokenSource
}

// Client reads SharePoint sites of one web application origin.
type Client struct {
	opts Options

	mu          sync.Mutex
	origin      *url.URL
	http        *http.Client
	baseCtx     context.Context
	opTimeout   time.Duration
	maxReadSize int64
	pacer       *smb.Pacer
	webs        map[string]webInfo
	// searchIDs maps site URLs from DiscoverSites to the site collection
	// IDs search sent with them.
	searchIDs map[string]string
	// exports maps "share|virtual path" to the list it renders.
	exports map[string]listRef
	// anonymous is set when the client sends no credentials.
	anonymous bool
}

type webInfo struct {
	serverRelative string
	title          string
	// anonymousOnly marks a site the account may not open but that answers
	// anonymous requests: it is reported, not walked (SharePoint does not
	// serve its REST API to anonymous users by default).
	anonymousOnly bool
}

// NewClient returns a client for opts.Sites.
func NewClient(opts Options) *Client {
	if opts.MaxVersions < 0 {
		opts.MaxVersions = 0
	}
	return &Client{opts: opts, webs: map[string]webInfo{}, exports: map[string]listRef{}, pacer: smb.NewPacer()}
}

// Origin returns the scheme and host of a site URL ("http://intranet"), the
// host name the scanner uses for its findings.
func Origin(site string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(site))
	if err != nil {
		return "", fmt.Errorf("sharepoint site %q: %w", site, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("sharepoint site %q: use an http:// or https:// URL", site)
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// IsHost reports whether host is a SharePoint origin rather than an SMB host.
func IsHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	return strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://")
}

func (c *Client) SetMaxReadSize(limit int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxReadSize = limit
}

func (c *Client) SetOperationContext(ctx context.Context, timeout time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.baseCtx, c.opTimeout = ctx, timeout
}

// SetPacing adds a random delay before each request.
func (c *Client) SetPacing(p smb.Pacing) {
	c.pacer.Set(p)
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	return nil
}

// ConnectWithAuth prepares authentication for host (an origin such as
// "http://intranet") and checks that the first site answers.
func (c *Client) ConnectWithAuth(host string, auth smb.Auth) error {
	origin, err := url.Parse(strings.TrimRight(strings.TrimSpace(host), "/"))
	if err != nil || origin.Host == "" {
		return fmt.Errorf("sharepoint host %q is not a URL", host)
	}
	base := c.opts.Transport
	if base == nil {
		dial := c.opts.Dial
		if dial == nil {
			dial = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
		base = &http.Transport{
			Proxy:               nil,
			DialContext:         dial,
			MaxConnsPerHost:     1, // NTLM authenticates the connection
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  false,
		}
	}
	var rt http.RoundTripper = base
	switch {
	case c.opts.Tokens != nil:
		rt = &bearerTransport{base: base, tokens: c.opts.Tokens, resource: strings.ToLower(origin.Scheme + "://" + origin.Host)}
	default:
		var err error
		if rt, err = authTransport(base, origin, auth); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.origin = origin
	c.http = &http.Client{
		Transport: rt,
		// SharePoint redirects to its sign-in page when access is denied;
		// a redirect is treated as an answer, not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c.webs = map[string]webInfo{}
	c.exports = map[string]listRef{}
	c.anonymous = c.opts.Tokens == nil && auth.Mode == smb.AuthModeNull
	c.mu.Unlock()

	sites := c.siteURLs()
	if len(sites) == 0 {
		return fmt.Errorf("sharepoint host %s: no site URLs", host)
	}
	var web struct {
		ServerRelativeURL string `json:"ServerRelativeUrl"`
	}
	// Any site the account can open proves the connection: a site that is
	// missing or refuses the authenticated account is passed over for the
	// next one. Any other answer, rejected credentials above all, ends the
	// check so they are not sent again for every site.
	var firstErr error
	denied := false
	for _, site := range sites {
		err := c.getJSON(site+"/_api/web?$select=ServerRelativeUrl", &web)
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("authenticate to %s: %w", site, err)
		}
		if errors.Is(err, os.ErrPermission) {
			denied = true
		}
		if !siteRefused(err) {
			break
		}
	}
	// Anonymous requests rarely get the REST API even on an anonymous
	// site; such a site is still reported.
	if c.opts.Tokens == nil && auth.Mode == smb.AuthModeNull && denied {
		for _, site := range sites {
			if c.answersAnonymously(site) {
				return nil
			}
		}
	}
	return firstErr
}

// authTransport returns the transport that authenticates requests to origin
// as auth: NTLM, Kerberos or none.
func authTransport(base http.RoundTripper, origin *url.URL, auth smb.Auth) (http.RoundTripper, error) {
	switch auth.Mode {
	case smb.AuthModePassword, smb.AuthModeNTHash, smb.AuthModeGuest:
		domain, user := splitUser(auth.Username)
		if domain == "" {
			domain = auth.Domain
		}
		creds := ntlmCredentials{domain: domain, user: user, password: auth.Password, workstation: strings.TrimSpace(auth.Workstation)}
		if auth.Mode == smb.AuthModeNTHash {
			creds.ntHash = append([]byte(nil), auth.NTHash[:]...)
		}
		return &ntlmTransport{base: base, creds: creds}, nil
	case smb.AuthModeNull:
		// Anonymous: requests carry no credentials.
		return base, nil
	case smb.AuthModeKerberos:
		if net.ParseIP(origin.Hostname()) != nil && !strings.HasPrefix(strings.ToUpper(auth.SPN), "HTTP/") {
			return nil, fmt.Errorf("sharepoint: Kerberos needs a host name, not the address %s", origin.Hostname())
		}
		spn := ""
		if strings.HasPrefix(strings.ToUpper(auth.SPN), "HTTP/") {
			spn = auth.SPN
		}
		kt, err := newKerberosTransport(base, auth.CCache, spn)
		if err != nil {
			return nil, fmt.Errorf("sharepoint: %w", err)
		}
		return kt, nil
	default:
		return nil, fmt.Errorf("sharepoint: %s authentication is not supported", auth.Mode)
	}
}

// siteRefused reports whether the server answered for one site only: the
// site does not exist or refuses the authenticated account (403, or
// SharePoint's 401 access-denied error).
func siteRefused(err error) bool {
	var status *httpStatusError
	return errors.As(err, &status) && (status.accessDenied || status.status == http.StatusForbidden || status.status == http.StatusNotFound)
}

// ListShares returns every site (web) reachable from the configured sites:
// the sites themselves and their subsites the account can see.
func (c *Client) ListShares() ([]smb.ShareInfo, error) {
	seen := map[string]bool{}
	var shares []smb.ShareInfo
	var errs []error
	var visit func(siteURL string, depth int)
	visit = func(siteURL string, depth int) {
		var web struct {
			Title             string `json:"Title"`
			ServerRelativeURL string `json:"ServerRelativeUrl"`
		}
		if err := c.getJSON(siteURL+"/_api/web?$select=Title,ServerRelativeUrl", &web); err != nil {
			if errors.Is(err, os.ErrPermission) && c.answersAnonymously(siteURL) {
				if u, perr := url.Parse(siteURL); perr == nil {
					share := shareName(u.Path)
					if !seen[strings.ToLower(share)] {
						seen[strings.ToLower(share)] = true
						c.mu.Lock()
						c.webs[strings.ToLower(share)] = webInfo{serverRelative: share, anonymousOnly: true}
						c.mu.Unlock()
						shares = append(shares, smb.ShareInfo{Name: share, Description: "(anonymous access only)", Type: "sharepoint-site"})
					}
				}
				return
			}
			if !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			return
		}
		share := shareName(web.ServerRelativeURL)
		if seen[strings.ToLower(share)] {
			return
		}
		seen[strings.ToLower(share)] = true
		c.mu.Lock()
		c.webs[strings.ToLower(share)] = webInfo{serverRelative: web.ServerRelativeURL, title: web.Title}
		c.mu.Unlock()
		shares = append(shares, smb.ShareInfo{Name: share, Description: web.Title, Type: "sharepoint-site"})
		if depth >= 20 {
			return
		}
		var subs struct {
			Value []struct {
				ServerRelativeURL string `json:"ServerRelativeUrl"`
			} `json:"value"`
		}
		if err := c.getJSON(siteURL+"/_api/web/getsubwebsfilteredforcurrentuser(nwebtemplatefilter=-1,nconfigurationfilter=0)?$select=ServerRelativeUrl", &subs); err != nil {
			return
		}
		for _, sub := range subs.Value {
			visit(c.webURL(sub.ServerRelativeURL), depth+1)
		}
	}
	for _, site := range c.siteURLs() {
		visit(site, 0)
	}
	sort.SliceStable(shares, func(i, j int) bool { return strings.ToLower(shares[i].Name) < strings.ToLower(shares[j].Name) })
	if len(shares) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return shares, nil
}

// WalkShareWithOptions reports every file in the site's document libraries,
// and the earlier versions of files that have them.
func (c *Client) WalkShareWithOptions(share string, opts smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	if fn == nil {
		return fmt.Errorf("walk callback cannot be nil")
	}
	web, err := c.web(share)
	if err != nil {
		return err
	}
	if web.anonymousOnly {
		return nil
	}
	webURL := c.webURL(web.serverRelative)
	var lists struct {
		Value []listSummary `json:"value"`
	}
	if err := c.getJSON(webURL+"/_api/web/lists?$select=Id,Title,BaseTemplate,Hidden,ItemCount,DefaultViewUrl,LastItemModifiedDate,RootFolder/ServerRelativeUrl&$expand=RootFolder", &lists); err != nil {
		return fmt.Errorf("list libraries of %s: %w", webURL, err)
	}
	for _, list := range lists.Value {
		isLibrary, isList := libraryTemplates[list.BaseTemplate], listTemplates[list.BaseTemplate]
		if list.Hidden || (!isLibrary && !isList) {
			continue
		}
		rootPath := relativeTo(web.serverRelative, list.RootFolder.ServerRelativeURL)
		if rootPath == "" {
			continue
		}
		if opts.ShouldDescend != nil && !opts.ShouldDescend(rootPath) {
			continue
		}
		if opts.CurrentDirectory != nil {
			opts.CurrentDirectory(rootPath)
		}
		var err error
		if isLibrary {
			err = c.walkLibrary(webURL, web, list.ID, rootPath, opts, fn)
		} else {
			err = c.walkList(webURL, web, list, opts, fn)
		}
		if err != nil {
			if isAccessError(err) {
				if opts.SkippedDirectory != nil {
					opts.SkippedDirectory(rootPath, err)
				}
				continue
			}
			return err
		}
	}
	return nil
}

type listSummary struct {
	ID                   string `json:"Id"`
	Title                string `json:"Title"`
	BaseTemplate         int    `json:"BaseTemplate"`
	Hidden               bool   `json:"Hidden"`
	ItemCount            int    `json:"ItemCount"`
	DefaultViewURL       string `json:"DefaultViewUrl"`
	LastItemModifiedDate string `json:"LastItemModifiedDate"`
	RootFolder           struct {
		ServerRelativeURL string `json:"ServerRelativeUrl"`
	} `json:"RootFolder"`
}

type listItem struct {
	ID        int    `json:"ID"`
	FSObjType int    `json:"FSObjType"`
	FileRef   string `json:"FileRef"`
	Modified  string `json:"Modified"`
	UIVersion int    `json:"OData__UIVersion"`
	File      *struct {
		Length string `json:"Length"`
	} `json:"File"`
}

func (c *Client) walkLibrary(webURL string, web webInfo, listID, libraryPath string, opts smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	lastID := 0
	for {
		query := fmt.Sprintf("%s/_api/web/lists(guid'%s')/items?$select=ID,FSObjType,FileRef,Modified,OData__UIVersion,File/Length&$expand=File&$filter=ID%%20gt%%20%d&$orderby=ID&$top=%d",
			webURL, listID, lastID, itemPageSize)
		var page struct {
			Value []listItem `json:"value"`
		}
		if err := c.getJSON(query, &page); err != nil {
			return fmt.Errorf("list files in %s: %w", libraryPath, err)
		}
		if len(page.Value) == 0 {
			return nil
		}
		for _, item := range page.Value {
			if item.ID > lastID {
				lastID = item.ID
			}
			if item.FSObjType != 0 {
				continue
			}
			rel := relativeTo(web.serverRelative, item.FileRef)
			if rel == "" || !pathAllowed(rel, opts) {
				continue
			}
			size := int64(0)
			if item.File != nil {
				size, _ = strconv.ParseInt(item.File.Length, 10, 64)
			}
			modified, _ := time.Parse(time.RFC3339, item.Modified)
			if err := fn(remoteFile(c.originString(), web, rel, size, modified)); err != nil {
				return err
			}
			if c.opts.MaxVersions > 0 && item.UIVersion > 512 {
				if err := c.walkVersions(webURL, web, item.FileRef, rel, fn); err != nil {
					if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
			}
		}
		if len(page.Value) < itemPageSize {
			return nil
		}
	}
}

// walkVersions reports the most recent earlier versions of a file under
// their history URL.
func (c *Client) walkVersions(webURL string, web webInfo, fileRef, currentRel string, fn func(smb.RemoteFile) error) error {
	var versions struct {
		Value []struct {
			URL     string `json:"Url"`
			Size    int64  `json:"Size"`
			Created string `json:"Created"`
			ID      int    `json:"ID"`
		} `json:"value"`
	}
	query := webURL + "/_api/web/GetFileByServerRelativeUrl('" + odataString(fileRef) + "')/Versions?$select=ID,Url,Size,Created"
	if err := c.getJSON(query, &versions); err != nil {
		return err
	}
	sort.SliceStable(versions.Value, func(i, j int) bool { return versions.Value[i].ID > versions.Value[j].ID })
	for i, version := range versions.Value {
		if i >= c.opts.MaxVersions {
			break
		}
		// A version is in scope when its file is: the path filters and
		// depth were applied to the current file, not to the history URL.
		rel := strings.TrimLeft(version.URL, "/")
		if rel == "" {
			continue
		}
		created, _ := time.Parse(time.RFC3339, version.Created)
		file := remoteFile(c.originString(), web, rel, version.Size, created)
		file.ScopePath = currentRel
		if err := fn(file); err != nil {
			return err
		}
	}
	return nil
}

func remoteFile(origin string, web webInfo, rel string, size int64, modified time.Time) smb.RemoteFile {
	name := path.Base(rel)
	return smb.RemoteFile{
		Host:       origin,
		Share:      shareName(web.serverRelative),
		Path:       rel,
		Name:       name,
		Size:       size,
		ModifiedAt: modified,
		Extension:  strings.ToLower(path.Ext(name)),
	}
}

// ReadFile downloads a file, refusing one above the read limit.
func (c *Client) ReadFile(share, filePath string) ([]byte, error) {
	limit := c.readLimit()
	if ref, ok := c.exportRef(share, filePath); ok {
		return c.readExport(share, filePath, ref, limit, false)
	}
	resp, err := c.download(share, filePath, 0)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if limit > 0 && resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s on %s is %d bytes, limit is %d", ErrFileTooLarge, filePath, share, resp.ContentLength, limit)
	}
	reader := io.Reader(resp.Body)
	if limit > 0 {
		reader = io.LimitReader(resp.Body, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("read %s on %s: %w", filePath, share, err)
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s on %s exceeded the read limit", ErrFileTooLarge, filePath, share)
	}
	return data, nil
}

// ReadFilePrefix downloads at most limit leading bytes of a file.
func (c *Client) ReadFilePrefix(share, filePath string, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("read prefix of %s on %s: limit must be positive", filePath, share)
	}
	if ref, ok := c.exportRef(share, filePath); ok {
		return c.readExport(share, filePath, ref, limit, true)
	}
	resp, err := c.download(share, filePath, limit)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, fmt.Errorf("read %s on %s: %w", filePath, share, err)
	}
	return data, nil
}

func (c *Client) download(share, filePath string, prefix int64) (*http.Response, error) {
	web, err := c.web(share)
	if err != nil {
		return nil, err
	}
	rel := strings.Trim(strings.ReplaceAll(filePath, `\`, "/"), "/")
	target := c.originString() + escapePath(strings.TrimRight(web.serverRelative, "/")+"/"+rel)
	if c.opts.Tokens != nil {
		target = onlineFileURL(c.originString(), web.serverRelative, rel)
	}
	header := http.Header{}
	if prefix > 0 {
		header.Set("Range", "bytes=0-"+strconv.FormatInt(prefix-1, 10))
	}
	resp, err := c.do(target, header)
	if err != nil {
		return nil, fmt.Errorf("read %s on %s: %w", filePath, share, err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		drain(resp)
		return nil, fmt.Errorf("read %s on %s: %w", filePath, share, statusError(resp.StatusCode))
	}
	return resp, nil
}

func (c *Client) getJSON(target string, out any) error {
	resp, err := c.do(target, http.Header{"Accept": {"application/json;odata=nometadata"}})
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		err := statusError(resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized && accessDeniedBody(resp.Body) {
			err.(*httpStatusError).accessDenied = true
		}
		return fmt.Errorf("GET %s: %w", target, err)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out); err != nil {
		return fmt.Errorf("GET %s: decode: %w", target, err)
	}
	return nil
}

// do sends a GET request bounded by the operation timeout, retrying once
// when the server asks the client to slow down.
func (c *Client) do(target string, header http.Header) (*http.Response, error) {
	c.mu.Lock()
	client, base, timeout, agent := c.http, c.baseCtx, c.opTimeout, c.opts.UserAgent
	c.mu.Unlock()
	if client == nil {
		return nil, fmt.Errorf("sharepoint: not connected")
	}
	if base == nil {
		base = context.Background()
	}
	for attempt := 0; ; attempt++ {
		if err := c.pacer.Wait(base); err != nil {
			return nil, err
		}
		ctx, cancel := base, context.CancelFunc(func() {})
		if timeout > 0 {
			ctx, cancel = context.WithTimeout(base, timeout)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		for key, values := range header {
			req.Header[key] = values
		}
		if agent != "" {
			req.Header.Set("User-Agent", agent)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return nil, err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < 3 {
			wait := retryAfter(resp.Header.Get("Retry-After"))
			drain(resp)
			cancel()
			select {
			case <-base.Done():
				return nil, base.Err()
			case <-time.After(wait):
			}
			continue
		}
		resp.Body = cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return resp, nil
	}
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func retryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 {
		if seconds > 120 {
			seconds = 120
		}
		return time.Duration(seconds) * time.Second
	}
	return 10 * time.Second
}

// statusError maps HTTP status codes to the errors the scanner understands.
func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusFound:
		return &httpStatusError{status: status, kind: os.ErrPermission}
	case http.StatusNotFound:
		return &httpStatusError{status: status, kind: os.ErrNotExist}
	default:
		return &httpStatusError{status: status}
	}
}

// httpStatusError is an HTTP status answer; it wraps os.ErrPermission or
// os.ErrNotExist where those apply.
type httpStatusError struct {
	status int
	kind   error
	// accessDenied marks a 401 that SharePoint itself sent to an
	// authenticated account without access, as opposed to rejected
	// credentials.
	accessDenied bool
}

// accessDeniedBody reports whether a 401 body is SharePoint's REST error for
// an authenticated account without access to the resource
// ("-2147024891, System.UnauthorizedAccessException"). A 401 for rejected
// credentials comes without it.
func accessDeniedBody(body io.Reader) bool {
	data, _ := io.ReadAll(io.LimitReader(body, 4096))
	return bytes.Contains(data, []byte("System.UnauthorizedAccessException"))
}

func (e *httpStatusError) Error() string {
	if e.kind == nil {
		return fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("HTTP %d: %v", e.status, e.kind)
}

func (e *httpStatusError) Unwrap() error { return e.kind }

func (c *Client) readLimit() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxReadSize
}

func (c *Client) originString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.origin == nil {
		return ""
	}
	return strings.TrimRight(c.origin.Scheme+"://"+c.origin.Host, "/")
}

// webURL is the absolute URL of a web, without a trailing slash, so
// "/_api/..." can be appended.
func (c *Client) webURL(serverRelative string) string {
	return c.originString() + strings.TrimRight(escapePath("/"+strings.Trim(serverRelative, "/")), "/")
}

func (c *Client) siteURLs() []string {
	origin := strings.ToLower(c.originString())
	var sites []string
	for _, site := range c.opts.Sites {
		site = strings.TrimRight(strings.TrimSpace(site), "/")
		if o, err := Origin(site); err == nil && o == origin {
			sites = append(sites, site)
		}
	}
	return sites
}

func (c *Client) web(share string) (webInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	web, ok := c.webs[strings.ToLower(share)]
	if !ok {
		return webInfo{}, fmt.Errorf("sharepoint site %s is not known: %w", share, os.ErrNotExist)
	}
	return web, nil
}

// shareName is the share name of a web: its server-relative URL.
func shareName(serverRelative string) string {
	name := "/" + strings.Trim(serverRelative, "/")
	return name
}

// relativeTo returns full (a server-relative URL) relative to the web at
// base, or "" when it is not below it.
func relativeTo(base, full string) string {
	base = "/" + strings.Trim(base, "/")
	full = "/" + strings.TrimLeft(full, "/")
	if base == "/" {
		return strings.Trim(full, "/")
	}
	if !strings.HasPrefix(strings.ToLower(full), strings.ToLower(base)+"/") {
		return ""
	}
	return strings.Trim(full[len(base):], "/")
}

// pathAllowed applies the walk's depth and include/exclude path options.
func pathAllowed(rel string, opts smb.WalkOptions) bool {
	if opts.MaxDepth > 0 && strings.Count(rel, "/") > opts.MaxDepth {
		return false
	}
	lower := strings.ToLower(rel)
	for _, blocked := range opts.ExcludePaths {
		if prefix := strings.ToLower(strings.Trim(strings.ReplaceAll(blocked, `\`, "/"), "/")); prefix != "" && (lower == prefix || strings.HasPrefix(lower, prefix+"/")) {
			return false
		}
	}
	if len(opts.IncludePaths) == 0 {
		return true
	}
	for _, allowed := range opts.IncludePaths {
		if prefix := strings.ToLower(strings.Trim(strings.ReplaceAll(allowed, `\`, "/"), "/")); prefix == "" || lower == prefix || strings.HasPrefix(lower, prefix+"/") {
			return true
		}
	}
	return false
}

// escapePath percent-encodes each segment of a server-relative URL path.
func escapePath(p string) string {
	segments := strings.Split(p, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

// onlineFileURL is the REST address of a file's content: SharePoint Online
// takes an access token only on /_api/ addresses, not on a file's own URL.
// An earlier version ("_vti_history/<id>/<path>") is read from the file's
// versions.
func onlineFileURL(origin, webRelative, rel string) string {
	webRelative = strings.TrimRight(webRelative, "/")
	value := "$value"
	if rest, ok := strings.CutPrefix(rel, "_vti_history/"); ok {
		if id, path, ok := strings.Cut(rest, "/"); ok {
			if _, err := strconv.Atoi(id); err == nil {
				rel, value = path, "versions("+id+")/$value"
			}
		}
	}
	return origin + escapePath(webRelative) + "/_api/web/GetFileByServerRelativePath(decodedurl='" + odataString(webRelative+"/"+rel) + "')/" + value
}

// odataString escapes a value for a single-quoted OData string literal in a
// URL path.
func odataString(value string) string {
	return url.PathEscape(strings.ReplaceAll(value, "'", "''"))
}

func splitUser(user string) (domain, name string) {
	user = strings.TrimSpace(user)
	switch {
	case strings.Contains(user, `\`):
		parts := strings.SplitN(user, `\`, 2)
		return parts[0], parts[1]
	case strings.Contains(user, "@"):
		parts := strings.SplitN(user, "@", 2)
		return parts[1], parts[0]
	default:
		return "", user
	}
}

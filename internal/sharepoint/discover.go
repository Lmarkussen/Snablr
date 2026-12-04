package sharepoint

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DialFunc dials a network address.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// NewDialer returns a dialer that resolves names with the system resolver
// and, when that fails, with the DNS server at dnsServer (such as a domain
// controller): lab and customer networks often use AD DNS the scanning host
// does not. A name without dots is also tried with the domain suffix, as a
// domain-joined client would. An empty dnsServer uses the system resolver
// only.
func NewDialer(dnsServer, domain string) DialFunc {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if strings.TrimSpace(dnsServer) == "" {
		return dialer.DialContext
	}
	lookup := NewLookup(dnsServer, domain)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || net.ParseIP(host) != nil {
			return dialer.DialContext(ctx, network, address)
		}
		if _, err := net.DefaultResolver.LookupHost(ctx, host); err == nil {
			return dialer.DialContext(ctx, network, address)
		}
		addrs, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, addr := range addrs {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// LookupFunc resolves a host name to its addresses.
type LookupFunc func(ctx context.Context, host string) ([]string, error)

// NewLookup resolves names as NewDialer does: the system resolver first,
// then the DNS server at dnsServer, with the domain suffix added to a name
// without dots. An IP address resolves to itself.
func NewLookup(dnsServer, domain string) LookupFunc {
	dnsServer = strings.TrimSpace(dnsServer)
	if dnsServer != "" {
		if _, _, err := net.SplitHostPort(dnsServer); err != nil {
			dnsServer = net.JoinHostPort(dnsServer, "53")
		}
	}
	fallback := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, dnsServer)
	}}
	return func(ctx context.Context, host string) ([]string, error) {
		if net.ParseIP(host) != nil {
			return []string{host}, nil
		}
		if addrs, err := net.DefaultResolver.LookupHost(ctx, host); err == nil && len(addrs) > 0 {
			return addrs, nil
		} else if dnsServer == "" {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		addrs, err := fallback.LookupHost(ctx, host)
		if (err != nil || len(addrs) == 0) && !strings.Contains(host, ".") && strings.TrimSpace(domain) != "" {
			addrs, err = fallback.LookupHost(ctx, host+"."+strings.Trim(strings.TrimSpace(domain), "."))
		}
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: %w", host, errors.Join(err, errors.New("no address from the system resolver or "+dnsServer)))
		}
		return addrs, nil
	}
}

// Fingerprint is a confirmed SharePoint web application.
type Fingerprint struct {
	// URL is the root site URL ("https://intranet/").
	URL string
	// Version is the MicrosoftSharePointTeamServices header, when sent.
	Version string
}

// sharePointHeaders identify SharePoint responses, also the 401 an
// unauthenticated request gets.
var sharePointHeaders = []string{"MicrosoftSharePointTeamServices", "SPRequestGuid", "X-SharePointHealthScore", "SPIisLatency"}

// ProbeHost checks host ("intranet" or "intranet:8080") over HTTPS and HTTP
// without credentials and reports the first scheme that answers as
// SharePoint. Certificates are not verified: the probe only reads headers.
func ProbeHost(ctx context.Context, host string, dial DialFunc, timeout time.Duration) (Fingerprint, bool) {
	for _, scheme := range []string{"https", "http"} {
		if fp, ok := ProbeOrigin(ctx, scheme+"://"+host, dial, timeout); ok {
			return fp, true
		}
	}
	return Fingerprint{}, false
}

// ProbeOrigin checks one origin ("http://intranet:8080") as ProbeHost does,
// without trying the other scheme.
func ProbeOrigin(ctx context.Context, origin string, dial DialFunc, timeout time.Duration) (Fingerprint, bool) {
	if dial == nil {
		dial = NewDialer("", "")
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:           nil,
			DialContext:     dial,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // fingerprint only
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	target := strings.TrimRight(origin, "/") + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Fingerprint{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return Fingerprint{}, false
	}
	drain(resp)
	for _, name := range sharePointHeaders {
		if resp.Header.Get(name) != "" {
			return Fingerprint{URL: target, Version: strings.TrimSpace(resp.Header.Get("MicrosoftSharePointTeamServices"))}, true
		}
	}
	return Fingerprint{}, false
}

// SiteID returns the ID of the site collection at siteURL, which is the same
// whichever of its web application's addresses the URL uses.
func (c *Client) SiteID(siteURL string) (string, error) {
	var site struct {
		ID string `json:"Id"`
	}
	if err := c.getJSON(strings.TrimRight(siteURL, "/")+"/_api/site?$select=Id", &site); err != nil {
		return "", err
	}
	return strings.ToLower(site.ID), nil
}

// DiscoverSites asks a connected web application for the site collections
// the account can see (SharePoint search, when the farm runs it) and for the
// account's My Site. The URLs can belong to other web applications.
func (c *Client) DiscoverSites() ([]string, error) {
	origin := c.originString()
	if origin == "" {
		return nil, fmt.Errorf("sharepoint: not connected")
	}
	seen := map[string]bool{}
	var sites []string
	ids := map[string]string{}
	add := func(raw string) {
		raw = strings.TrimRight(strings.TrimSpace(raw), "/")
		if _, err := Origin(raw); err != nil || seen[strings.ToLower(raw)] {
			return
		}
		seen[strings.ToLower(raw)] = true
		sites = append(sites, raw)
	}
	var searchErr error
	for start := 0; start < 50000; {
		var result struct {
			PrimaryQueryResult struct {
				RelevantResults struct {
					RowCount  int `json:"RowCount"`
					TotalRows int `json:"TotalRows"`
					Table     struct {
						Rows []struct {
							Cells []struct {
								Key   string `json:"Key"`
								Value string `json:"Value"`
							} `json:"Cells"`
						} `json:"Rows"`
					} `json:"Table"`
				} `json:"RelevantResults"`
			} `json:"PrimaryQueryResult"`
		}
		query := origin + "/_api/search/query?querytext='contentclass:STS_Site'&selectproperties='Path,SiteId'&trimduplicates=false&rowlimit=500&startrow=" + fmt.Sprint(start)
		if err := c.getJSON(query, &result); err != nil {
			searchErr = err
			break
		}
		rows := result.PrimaryQueryResult.RelevantResults.Table.Rows
		for _, row := range rows {
			var path, id string
			for _, cell := range row.Cells {
				switch cell.Key {
				case "Path":
					path = cell.Value
				case "SiteId":
					id = cell.Value
				}
			}
			if path != "" {
				add(path)
				if id = strings.ToLower(strings.Trim(strings.TrimSpace(id), "{}")); id != "" {
					ids[strings.ToLower(strings.TrimRight(strings.TrimSpace(path), "/"))] = id
				}
			}
		}
		if len(rows) == 0 || start+len(rows) >= result.PrimaryQueryResult.RelevantResults.TotalRows {
			break
		}
		start += len(rows)
	}
	var me struct {
		PersonalURL string `json:"PersonalUrl"`
	}
	if err := c.getJSON(origin+"/_api/SP.UserProfiles.PeopleManager/GetMyProperties?$select=PersonalUrl", &me); err == nil && me.PersonalURL != "" {
		if u, err := url.Parse(me.PersonalURL); err == nil && u.Host != "" {
			add(u.Scheme + "://" + u.Host)
			add(me.PersonalURL)
		}
	}
	c.mu.Lock()
	c.searchIDs = ids
	c.mu.Unlock()
	if len(sites) == 0 && searchErr != nil {
		return nil, searchErr
	}
	return sites, nil
}

// SearchSiteID returns the site collection ID search reported with a site
// URL that DiscoverSites returned, or "" when it sent none.
func (c *Client) SearchSiteID(site string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.searchIDs[strings.ToLower(strings.TrimRight(strings.TrimSpace(site), "/"))]
}

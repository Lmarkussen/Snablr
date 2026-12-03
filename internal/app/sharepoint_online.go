package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"snablr/internal/config"
	"snablr/internal/sharepoint"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// SharePoint Online sites are read with an Entra ID token: one the operator
// passes (--sharepoint-token) or one a device code sign-in returns
// (--sharepoint-device-code). The token source is set up once per scan,
// before the live view starts, and every SharePoint Online client uses it.

var (
	sharePointTokens         sharepoint.TokenSource
	sharePointDeviceCodeFunc = func(ctx context.Context, tenant string, show func(string)) (sharepoint.TokenSource, error) {
		return sharepoint.DeviceCodeSignIn(ctx, tenant, show)
	}
	sharePointDeviceCodeOutput io.Writer = os.Stderr
	graphBaseURL                         = sharepoint.GraphResource + "/v1.0"
	// onlineTransport carries SharePoint Online discovery requests; tests
	// replace it.
	onlineTransport http.RoundTripper
)

// onlineSites returns the SharePoint Online URLs among the scan's sites.
func onlineSites(scan config.ScanConfig) []string {
	var sites []string
	for _, site := range scan.SharePoint {
		if sharepoint.IsOnline(site) {
			sites = append(sites, site)
		}
	}
	return sites
}

// sharePointOnlineOnly reports a scan of SharePoint Online sites alone: it
// needs a token, not SMB or LDAP credentials.
func sharePointOnlineOnly(scan config.ScanConfig) bool {
	return sharePointOnly(scan) && !scan.DiscoverSharePoint && len(onlineSites(scan)) == len(scan.SharePoint)
}

// validateSharePointOnline checks the SharePoint Online sign-in options.
func validateSharePointOnline(scan config.ScanConfig) error {
	hasToken := strings.TrimSpace(scan.SharePointToken) != "" || strings.TrimSpace(os.Getenv("SNABLR_SHAREPOINT_TOKEN")) != ""
	if len(onlineSites(scan)) == 0 {
		if hasToken || scan.SharePointDeviceCode {
			return fmt.Errorf("--sharepoint-token and --sharepoint-device-code are for SharePoint Online: pass a https://<tenant>.sharepoint.com URL with --sharepoint")
		}
		return nil
	}
	if hasToken && scan.SharePointDeviceCode {
		return fmt.Errorf("use either --sharepoint-token or --sharepoint-device-code")
	}
	if !hasToken && !scan.SharePointDeviceCode {
		return fmt.Errorf("SharePoint Online needs a sign-in: pass --sharepoint-device-code, or an Entra ID token with --sharepoint-token")
	}
	return nil
}

// readSharePointToken returns the --sharepoint-token value: given inline,
// as @FILE, or through SNABLR_SHAREPOINT_TOKEN.
func readSharePointToken(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = strings.TrimSpace(os.Getenv("SNABLR_SHAREPOINT_TOKEN"))
	}
	if strings.HasPrefix(value, "@") {
		data, err := os.ReadFile(strings.TrimPrefix(value, "@"))
		if err != nil {
			return "", fmt.Errorf("--sharepoint-token: %w", err)
		}
		value = strings.TrimSpace(string(data))
	}
	return value, nil
}

// prepareSharePointOnline signs in to SharePoint Online and adds the sites
// search and the account's teams list to scan.SharePoint. It does nothing
// for a scan without SharePoint Online sites.
func prepareSharePointOnline(ctx context.Context, scan *config.ScanConfig, logger *logx.Logger) error {
	named := onlineSites(*scan)
	if len(named) == 0 {
		return nil
	}
	var tokens sharepoint.TokenSource
	if scan.SharePointDeviceCode {
		source, err := sharePointDeviceCodeFunc(ctx, onlineTenantDomain(named[0]), func(message string) {
			fmt.Fprintf(sharePointDeviceCodeOutput, "\nSharePoint Online sign-in: %s\n\n", message)
		})
		if err != nil {
			return fmt.Errorf("sharepoint online: %w", err)
		}
		tokens = source
	} else {
		value, err := readSharePointToken(scan.SharePointToken)
		if err != nil {
			return err
		}
		if tokens, err = sharepoint.ParseToken(value); err != nil {
			return fmt.Errorf("--sharepoint-token: %w", err)
		}
	}
	origin, _ := sharepoint.Origin(named[0])
	token, err := tokens.Token(ctx, origin)
	if err != nil {
		return fmt.Errorf("sharepoint online: %w", err)
	}
	identity := sharepoint.TokenIdentity(token)
	logger.Infof("sharepoint online: signed in as %s", valueOr(identity, "(account not named in the token)"))
	if strings.TrimSpace(scan.Username) == "" && identity != "" {
		// The scan's identity: scans of different accounts are not reused
		// for each other.
		scan.Username = identity
	}
	sharePointTokens = tokens

	tenants := map[string]bool{}
	for _, site := range named {
		tenants[sharepoint.OnlineTenant(site)] = true
	}
	var found []string
	for tenant := range tenants {
		found = append(found, discoverOnlineSites(ctx, tenant, tokens, logger)...)
	}
	var kept []string
	for _, site := range found {
		if !tenants[sharepoint.OnlineTenant(site)] {
			logger.Infof("sharepoint online: %s belongs to another tenant and is not scanned", site)
			continue
		}
		kept = append(kept, site)
	}
	before := len(uniqueSites(scan.SharePoint))
	scan.SharePoint = uniqueSites(append(scan.SharePoint, kept...))
	logger.Infof("sharepoint online: %d site URL(s) to scan (%d found by discovery)", len(onlineSites(*scan)), len(scan.SharePoint)-before)
	return nil
}

// onlineTenantDomain is the sign-in tenant of a SharePoint Online site:
// <tenant>.onmicrosoft.com for the public cloud, "organizations" elsewhere.
func onlineTenantDomain(site string) string {
	if u, err := url.Parse(site); err == nil && strings.HasSuffix(strings.ToLower(u.Hostname()), ".sharepoint.com") {
		return sharepoint.OnlineTenant(site) + ".onmicrosoft.com"
	}
	return "organizations"
}

// discoverOnlineSites returns the sites of one tenant that SharePoint search
// lists for the account and the sites of the teams and groups it belongs
// to, and the sites it follows.
func discoverOnlineSites(ctx context.Context, tenant string, tokens sharepoint.TokenSource, logger *logx.Logger) []string {
	root := "https://" + tenant + ".sharepoint.com"
	var sites []string
	client := sharepoint.NewClient(sharepoint.Options{Sites: []string{root}, Tokens: tokens, Transport: onlineTransport})
	if err := client.ConnectWithAuth(root, smb.Auth{}); err == nil {
		if more, err := client.DiscoverSites(); err == nil {
			logger.Infof("sharepoint online: search lists %d site(s)", len(more))
			sites = append(sites, more...)
		} else {
			logger.Infof("sharepoint online: no site list from search (%v)", err)
		}
	} else {
		logger.Infof("sharepoint online: %s: %v", root, err)
	}
	_ = client.Close()

	// Microsoft 365 groups, every team's among them, have a site; security
	// groups have none.
	var groupIDs []string
	next := "/me/memberOf/microsoft.graph.group?$select=id,groupTypes&$top=999"
	var groupErr error
	for page := 0; next != "" && page < 100; page++ {
		var groups struct {
			Value []struct {
				ID         string   `json:"id"`
				GroupTypes []string `json:"groupTypes"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if groupErr = graphGet(ctx, tokens, next, &groups); groupErr != nil {
			break
		}
		for _, group := range groups.Value {
			for _, kind := range group.GroupTypes {
				if strings.EqualFold(kind, "Unified") {
					groupIDs = append(groupIDs, group.ID)
					break
				}
			}
		}
		next = groups.NextLink
	}
	if groupErr != nil {
		logger.Warnf("sharepoint online: the account's groups and teams are not listed, so their sites are not scanned unless named (%v)", groupErr)
	} else {
		teamSites := 0
		for _, id := range groupIDs {
			var site struct {
				WebURL string `json:"webUrl"`
			}
			if err := graphGet(ctx, tokens, "/groups/"+url.PathEscape(id)+"/sites/root?$select=webUrl", &site); err != nil || site.WebURL == "" {
				logger.Infof("sharepoint online: group %s: no site (%v)", id, err)
				continue
			}
			sites = append(sites, site.WebURL)
			teamSites++
		}
		logger.Infof("sharepoint online: the account's %d Microsoft 365 group(s) and team(s) have %d site(s)", len(groupIDs), teamSites)
	}
	var followed struct {
		Value []struct {
			WebURL string `json:"webUrl"`
		} `json:"value"`
	}
	if err := graphGet(ctx, tokens, "/me/followedSites?$select=webUrl", &followed); err == nil {
		for _, site := range followed.Value {
			sites = append(sites, site.WebURL)
		}
	}
	return sites
}

var graphClient = &http.Client{Timeout: 60 * time.Second}

// graphThrottleBudget is how long one Graph request waits out throttling
// before it gives up.
const graphThrottleBudget = 5 * time.Minute

// graphGet reads one Microsoft Graph resource, waiting out throttling. path
// is relative to graphBaseURL, or a next-page link Graph returned.
func graphGet(ctx context.Context, tokens sharepoint.TokenSource, path string, out any) error {
	target := graphBaseURL + path
	if strings.HasPrefix(path, graphBaseURL+"/") {
		target = path
	}
	token, err := tokens.Token(ctx, sharepoint.GraphResource)
	if err != nil {
		return err
	}
	waited := time.Duration(0)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := graphClient.Do(req)
		if err != nil {
			return err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && waited < graphThrottleBudget {
			_ = resp.Body.Close()
			wait := 10 * time.Second
			if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
				wait = time.Duration(min(seconds, 60)) * time.Second
			}
			waited += wait
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("graph %s: HTTP %d", strings.SplitN(strings.TrimPrefix(target, graphBaseURL), "?", 2)[0], resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
	}
}

package app

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"snablr/internal/config"
	"snablr/internal/discovery"
	"snablr/internal/sharepoint"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

var (
	discoverSharePointHostsFunc = discovery.DiscoverSharePointHosts
	probeSharePointHostFunc     = sharepoint.ProbeHost
)

// discoverSharePoint finds SharePoint web applications and sites for
// --discover-sharepoint and adds them to scan.SharePoint: candidate host
// names from Active Directory, confirmed by their SharePoint response
// headers, then the site collections each farm's search returns for the
// account. Host names that the system resolver cannot find are resolved
// through the domain controller, which also becomes the DNS fallback of
// the scan's SharePoint clients.
func discoverSharePoint(ctx context.Context, scan *config.ScanConfig, logger *logx.Logger) error {
	if !scan.DiscoverSharePoint {
		return nil
	}
	found, err := discoverSharePointHostsFunc(ctx, discovery.LDAPOptions{
		Username:         scan.Username,
		Password:         scan.Password,
		AuthMode:         scan.AuthMode,
		KerberosCCache:   scan.KerberosCCache,
		LDAPSPN:          scan.LDAPSPN,
		Domain:           scan.Domain,
		DomainController: scan.DomainController,
		BaseDN:           scan.BaseDN,
	}, logger)
	if err != nil {
		return fmt.Errorf("sharepoint discovery: %w", err)
	}
	if strings.TrimSpace(scan.SharePointDNS) == "" {
		scan.SharePointDNS = found.DomainController
	}
	if strings.TrimSpace(scan.Domain) == "" {
		scan.Domain = found.DomainName
	}
	dial := sharepoint.NewDialer(scan.SharePointDNS, scan.Domain)

	// Explicit URLs' hosts are probed too, so their farms' sites are found.
	hosts := map[string]string{}
	for _, candidate := range found.Candidates {
		hosts[candidate.Host] = strings.Join(candidate.Sources, "+")
	}
	for _, site := range scan.SharePoint {
		if origin, err := sharepoint.Origin(site); err == nil {
			hosts[strings.SplitN(origin, "://", 2)[1]] = "--sharepoint"
		}
	}
	names := make([]string, 0, len(hosts))
	for host := range hosts {
		names = append(names, host)
	}
	sort.Strings(names)

	var mu sync.Mutex
	var confirmed []sharepoint.Fingerprint
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, host := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			fp, ok := probeSharePointHostFunc(ctx, host, dial, 8*time.Second)
			if !ok {
				logger.Debugf("sharepoint discovery: %s (%s) is not SharePoint", host, hosts[host])
				return
			}
			logger.Infof("sharepoint discovery: %s is SharePoint %s (found via %s)", fp.URL, valueOr(fp.Version, "(version not sent)"), hosts[host])
			mu.Lock()
			confirmed = append(confirmed, fp)
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	sort.Slice(confirmed, func(i, j int) bool { return confirmed[i].URL < confirmed[j].URL })

	// Credentials go only to origins the operator named or that answered as
	// SharePoint: a site that search or the user profile service lists under
	// any other origin is reported, not scanned.
	trusted := map[string]bool{}
	for _, site := range scan.SharePoint {
		if origin, err := sharepoint.Origin(site); err == nil {
			trusted[origin] = true
		}
	}
	for _, fp := range confirmed {
		if origin, err := sharepoint.Origin(fp.URL); err == nil {
			trusted[origin] = true
		}
	}

	sites := append([]string{}, scan.SharePoint...)
	for _, fp := range confirmed {
		sites = append(sites, fp.URL)
		client := sharepoint.NewClient(sharepoint.Options{Sites: []string{fp.URL}, Dial: dial})
		client.SetOperationContext(ctx, scan.SMBTimeout())
		auth, err := smbAuthForMode(fp.URL, *scan)
		if err == nil {
			err = client.ConnectWithAuth(strings.TrimRight(fp.URL, "/"), auth)
		}
		if err != nil {
			logger.Warnf("sharepoint discovery: %s: %v", fp.URL, err)
			_ = client.Close()
			continue
		}
		more, err := client.DiscoverSites()
		if err != nil {
			_ = client.Close()
			logger.Infof("sharepoint discovery: %s: no site list from search (%v); its root site and subsites are scanned", fp.URL, err)
			continue
		}
		logger.Infof("sharepoint discovery: %s: search lists %d site collection(s)", fp.URL, len(more))
		// Search answers with the web application's default address, which
		// may be another name than the one confirmed here: a site that also
		// answers under the confirmed address is scanned there, once.
		confirmedOrigin := strings.TrimRight(fp.URL, "/")
		for _, site := range more {
			if origin, err := sharepoint.Origin(site); err == nil && !strings.EqualFold(origin, confirmedOrigin) {
				if u, err := url.Parse(site); err == nil {
					local := confirmedOrigin + u.EscapedPath()
					if _, err := client.SiteID(local); err == nil {
						site = local
					}
				}
			}
			if origin, err := sharepoint.Origin(site); err != nil || !trusted[origin] {
				logger.Warnf("sharepoint discovery: %s is not on a confirmed SharePoint address and is not scanned; pass it with --sharepoint to scan it", site)
				continue
			}
			sites = append(sites, site)
		}
		_ = client.Close()
	}
	scan.SharePoint = dedupeSitesByID(ctx, uniqueSites(sites), *scan, dial, logger)
	logger.Infof("sharepoint discovery: %d candidate(s), %d SharePoint address(es), %d site URL(s) to scan", len(found.Candidates), len(confirmed), len(scan.SharePoint))
	return nil
}

// dedupeSitesByID drops site URLs that reach a site collection already in
// the list under another address. Sites whose ID cannot be read are kept.
func dedupeSitesByID(ctx context.Context, sites []string, scan config.ScanConfig, dial sharepoint.DialFunc, logger *logx.Logger) []string {
	clients := map[string]*sharepoint.Client{}
	defer func() {
		for _, c := range clients {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	seen := map[string]string{}
	var out []string
	for _, site := range sites {
		origin, err := sharepoint.Origin(site)
		if err != nil {
			continue
		}
		client, ok := clients[origin]
		if !ok {
			client = sharepoint.NewClient(sharepoint.Options{Sites: []string{site}, Dial: dial})
			client.SetOperationContext(ctx, scan.SMBTimeout())
			if auth, err := smbAuthForMode(site, scan); err != nil || client.ConnectWithAuth(origin, auth) != nil {
				client = nil
			}
			clients[origin] = client
		}
		if client != nil {
			if id, err := client.SiteID(site); err == nil && id != "" {
				if first, dup := seen[id]; dup {
					logger.Infof("sharepoint discovery: %s is the same site as %s", site, first)
					continue
				}
				seen[id] = site
			}
		}
		out = append(out, site)
	}
	return out
}

func uniqueSites(sites []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, site := range sites {
		site = strings.TrimRight(strings.TrimSpace(site), "/")
		if site == "" {
			continue
		}
		if _, err := sharepoint.Origin(site); err != nil {
			continue
		}
		key := strings.ToLower(site)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, site)
	}
	return out
}

// validateSharePointDiscovery checks --discover-sharepoint: it reads
// Active Directory, so it needs credentials LDAP accepts.
func validateSharePointDiscovery(scan config.ScanConfig) error {
	if !scan.DiscoverSharePoint {
		return nil
	}
	mode := smb.AuthMode(strings.ToLower(strings.TrimSpace(scan.SMBAuth)))
	if smb.CredentialFree(mode) {
		return fmt.Errorf("--discover-sharepoint reads Active Directory and needs credentials; pass --sharepoint URLs for a null-session or guest scan")
	}
	if mode == smb.AuthModeNTHash && normalizeLDAPAuthMode(scan.AuthMode) != discovery.AuthModeKerberos {
		return fmt.Errorf("--discover-sharepoint needs a password or Kerberos for LDAP; an NT hash only authenticates SMB and SharePoint")
	}
	return nil
}

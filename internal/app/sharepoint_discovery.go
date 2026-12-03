package app

import (
	"context"
	"fmt"
	"net"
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
	probeSharePointOriginFunc   = sharepoint.ProbeOrigin
	sharePointPortOpenFunc      = sharePointPortOpen
	sharePointLookupFunc        = sharepoint.NewLookup
)

// sharePointExtraPorts are ports besides 80 and 443 that SharePoint web
// applications are often given. Each is tried on every candidate host that
// accepts a TCP connection on it.
var sharePointExtraPorts = []string{"81", "8080", "8081", "8443"}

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
	// SharePoint Online sites are not on the domain's network: they are
	// set aside here and kept as they are.
	if online := onlineSites(*scan); len(online) > 0 {
		var onPrem []string
		for _, site := range scan.SharePoint {
			if !sharepoint.IsOnline(site) {
				onPrem = append(onPrem, site)
			}
		}
		scan.SharePoint = onPrem
		defer func() { scan.SharePoint = uniqueSites(append(scan.SharePoint, online...)) }()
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

	confirmed := probeSharePointHosts(ctx, names, hosts, dial, logger)
	sortFingerprints(confirmed)
	// A DNS name without a SharePoint-like name that points at a confirmed
	// server is probed too: web applications are often reached through
	// such aliases.
	aliases := sharePointAliases(ctx, found.DNSNames, hosts, confirmed, sharePointLookupFunc(scan.SharePointDNS, scan.Domain))
	if len(aliases) > 0 {
		aliasNames := make([]string, 0, len(aliases))
		for host := range aliases {
			aliasNames = append(aliasNames, host)
		}
		sort.Strings(aliasNames)
		// Aliases come after the addresses Active Directory names, so a
		// site reachable under both keeps the directory's name.
		found := probeSharePointHosts(ctx, aliasNames, aliases, dial, logger)
		sortFingerprints(found)
		confirmed = append(confirmed, found...)
	}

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

	// A search result on an origin not yet confirmed (such as a web
	// application's default address) is probed without credentials first.
	probedOrigins := map[string]bool{}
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
		// may be another name than the one confirmed here: a site that is the
		// same site collection under the confirmed address is scanned there,
		// once. The IDs must match: the same path under the confirmed address
		// can be another web application's site (its root, for one).
		// Once one result of an address is proven this way, that address is
		// another name for this web application, and its results the
		// account cannot read the ID of move with it.
		confirmedOrigin := strings.TrimRight(fp.URL, "/")
		rewritten := make([]string, len(more))
		sameApp := map[string]bool{}
		for i, site := range more {
			rewritten[i] = site
			if origin, err := sharepoint.Origin(site); err == nil && !strings.EqualFold(origin, confirmedOrigin) {
				if want := client.SearchSiteID(site); want != "" {
					local := confirmedOrigin + sitePath(site)
					if id, err := client.SiteID(local); err == nil && id == want {
						rewritten[i] = local
						sameApp[origin] = true
					}
				}
			}
		}
		for i, site := range more {
			if origin, err := sharepoint.Origin(site); err == nil && sameApp[origin] {
				rewritten[i] = confirmedOrigin + sitePath(site)
			}
		}
		for _, site := range rewritten {
			if origin, err := sharepoint.Origin(site); err == nil && !trusted[origin] {
				if _, done := probedOrigins[origin]; !done {
					found, ok := probeSharePointOriginFunc(ctx, origin, dial, 8*time.Second)
					probedOrigins[origin] = ok
					if ok {
						trusted[origin] = true
						logger.Infof("sharepoint discovery: %s is SharePoint %s (found via search on %s)", found.URL, valueOr(found.Version, "(version not sent)"), confirmedOrigin)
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

// probeSharePointHosts probes each host on the default ports and, where a
// TCP connection succeeds, on sharePointExtraPorts. sources names where each
// host was found, for the log.
func probeSharePointHosts(ctx context.Context, names []string, sources map[string]string, dial sharepoint.DialFunc, logger *logx.Logger) []sharepoint.Fingerprint {
	var mu sync.Mutex
	var confirmed []sharepoint.Fingerprint
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	probe := func(host, source string, timeout time.Duration) {
		defer wg.Done()
		defer func() { <-sem }()
		fp, ok := probeSharePointHostFunc(ctx, host, dial, timeout)
		if !ok {
			logger.Debugf("sharepoint discovery: %s (%s) is not SharePoint", host, source)
			return
		}
		logger.Infof("sharepoint discovery: %s is SharePoint %s (found via %s)", fp.URL, valueOr(fp.Version, "(version not sent)"), source)
		mu.Lock()
		confirmed = append(confirmed, fp)
		mu.Unlock()
	}
	for _, host := range names {
		wg.Add(1)
		sem <- struct{}{}
		go probe(host, sources[host], 8*time.Second)
		if _, _, err := net.SplitHostPort(host); err == nil {
			continue
		}
		for _, port := range sharePointExtraPorts {
			wg.Add(1)
			sem <- struct{}{}
			go func(address string) {
				if !sharePointPortOpenFunc(ctx, dial, address, 2*time.Second) {
					wg.Done()
					<-sem
					return
				}
				probe(address, sources[host]+", port "+port, 8*time.Second)
			}(net.JoinHostPort(host, port))
		}
	}
	wg.Wait()
	return confirmed
}

// sharePointPortOpen reports whether address accepts a TCP connection
// within timeout.
func sharePointPortOpen(ctx context.Context, dial sharepoint.DialFunc, address string, timeout time.Duration) bool {
	if dial == nil {
		dial = sharepoint.NewDialer("", "")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// sharePointAliases returns the DNS names, among those not probed yet, that
// resolve to an address of a confirmed SharePoint server, with the source
// to log for each.
func sharePointAliases(ctx context.Context, dnsNames []string, probed map[string]string, confirmed []sharepoint.Fingerprint, lookup sharepoint.LookupFunc) map[string]string {
	if len(dnsNames) == 0 || len(confirmed) == 0 || lookup == nil {
		return nil
	}
	resolve := func(host string) []string {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, _ := lookup(ctx, host)
		return addrs
	}
	servers := map[string]string{}
	for _, fp := range confirmed {
		u, err := url.Parse(fp.URL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		for _, addr := range resolve(u.Hostname()) {
			servers[addr] = u.Hostname()
		}
	}
	if len(servers) == 0 {
		return nil
	}
	var mu sync.Mutex
	aliases := map[string]string{}
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, name := range dnsNames {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if _, done := probed[name]; done || name == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, addr := range resolve(name) {
				if server, ok := servers[addr]; ok {
					mu.Lock()
					aliases[name] = "dns alias of " + server
					mu.Unlock()
					return
				}
			}
		}(name)
	}
	wg.Wait()
	return aliases
}

// dedupeSitesByID drops site URLs that reach a site collection already in
// the list under another address. Sites whose ID cannot be read are kept,
// except that two addresses whose sites at the same path have the same ID are
// one web application: an unreadable site under the later address is kept
// under the earlier one only.
func dedupeSitesByID(ctx context.Context, sites []string, scan config.ScanConfig, dial sharepoint.DialFunc, logger *logx.Logger) []string {
	clients := map[string]*sharepoint.Client{}
	defer func() {
		for _, c := range clients {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	ids := make([]string, len(sites))
	for i, site := range sites {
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
			if id, err := client.SiteID(site); err == nil {
				ids[i] = id
			}
		}
	}
	// sameApp maps an address to the earlier address of the same web
	// application.
	first := map[string]int{}
	sameApp := map[string]string{}
	for i, site := range sites {
		if ids[i] == "" {
			continue
		}
		j, dup := first[ids[i]]
		if !dup {
			first[ids[i]] = i
			continue
		}
		origin, _ := sharepoint.Origin(site)
		earlier, _ := sharepoint.Origin(sites[j])
		if origin != earlier && strings.EqualFold(sitePath(site), sitePath(sites[j])) {
			if _, known := sameApp[origin]; !known {
				sameApp[origin] = earlier
			}
		}
	}
	kept := map[string]bool{}
	var out []string
	for i, site := range sites {
		origin, err := sharepoint.Origin(site)
		if err != nil {
			continue
		}
		if ids[i] != "" {
			if j := first[ids[i]]; j != i {
				logger.Infof("sharepoint discovery: %s is the same site as %s", site, sites[j])
				continue
			}
		} else if earlier, ok := sameApp[origin]; ok {
			moved := strings.TrimRight(earlier+sitePath(site), "/")
			if kept[strings.ToLower(moved)] {
				logger.Infof("sharepoint discovery: %s is the same site as %s", site, moved)
				continue
			}
			logger.Infof("sharepoint discovery: %s is scanned as %s, the same web application", site, moved)
			site = moved
		}
		if kept[strings.ToLower(site)] {
			continue
		}
		kept[strings.ToLower(site)] = true
		out = append(out, site)
	}
	return out
}

// sitePath is the path of a site URL, without a trailing slash.
func sitePath(site string) string {
	u, err := url.Parse(site)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.EscapedPath(), "/")
}

func sortFingerprints(fps []sharepoint.Fingerprint) {
	sort.Slice(fps, func(i, j int) bool { return fps[i].URL < fps[j].URL })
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

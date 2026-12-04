package app

import (
	"fmt"
	"sort"
	"strings"

	"snablr/internal/config"
	"snablr/internal/planner"
	"snablr/internal/sharepoint"
)

// sharePointVersions is the number of earlier versions read per SharePoint
// file.
func sharePointVersions(scan config.ScanConfig) int {
	if scan.SharePointVersions != nil {
		return *scan.SharePointVersions
	}
	return sharepoint.DefaultMaxVersions
}

// validateSharePointTargets checks the --sharepoint site URLs.
func validateSharePointTargets(scan config.ScanConfig) error {
	if err := validateSharePointDiscovery(scan); err != nil {
		return err
	}
	if len(scan.SharePoint) == 0 && !scan.DiscoverSharePoint {
		if scan.SharePointVersions != nil {
			return fmt.Errorf("--sharepoint-versions is only used with --sharepoint")
		}
		return nil
	}
	for _, site := range scan.SharePoint {
		if _, err := sharepoint.Origin(site); err != nil {
			return fmt.Errorf("--sharepoint: %w", err)
		}
	}
	if sharePointVersions(scan) < 0 {
		return fmt.Errorf("--sharepoint-versions cannot be negative")
	}
	return nil
}

// sharePointOnly reports a scan of SharePoint sites without SMB targets: no
// SMB hosts are resolved or discovered.
func sharePointOnly(scan config.ScanConfig) bool {
	return (len(scan.SharePoint) > 0 || scan.DiscoverSharePoint) && len(scan.Targets) == 0 && strings.TrimSpace(scan.TargetsFile) == ""
}

// sharePointHosts returns one planned host per SharePoint web application
// origin, in a stable order.
func sharePointHosts(scan config.ScanConfig) []planner.PlannedTarget {
	seen := map[string]bool{}
	var origins []string
	for _, site := range scan.SharePoint {
		origin, err := sharepoint.Origin(site)
		if err != nil || seen[origin] {
			continue
		}
		seen[origin] = true
		origins = append(origins, origin)
	}
	sort.Strings(origins)
	hosts := make([]planner.PlannedTarget, 0, len(origins))
	for _, origin := range origins {
		hosts = append(hosts, planner.PlannedTarget{Host: origin, Source: "sharepoint", Reason: "sharepoint site"})
	}
	return hosts
}

// newScanClientForHost returns the SharePoint client for a SharePoint origin
// and the SMB client otherwise.
func newScanClientForHost(host string, scan config.ScanConfig) scanClient {
	if !sharepoint.IsHost(host) {
		return newScanClientFunc()
	}
	origin := strings.ToLower(strings.TrimSpace(host))
	var sites []string
	for _, site := range scan.SharePoint {
		if o, err := sharepoint.Origin(site); err == nil && o == origin {
			sites = append(sites, site)
		}
	}
	opts := sharepoint.Options{Sites: sites, MaxVersions: sharePointVersions(scan), Dial: sharepoint.NewDialer(firstNonEmpty(scan.SharePointDNS, scan.DomainController), scan.Domain)}
	if sharepoint.IsOnline(origin) {
		// SharePoint Online is public: its names resolve through the
		// system resolver, and an Entra ID token signs the requests.
		opts.Dial, opts.Tokens = nil, sharePointTokens
	}
	if scan.Stealth {
		opts.UserAgent = stealthUserAgent
	}
	return newSharePointClientFunc(opts)
}

// stealthUserAgent is a common browser User-Agent sent in stealth mode.
const stealthUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"

var newSharePointClientFunc = func(opts sharepoint.Options) scanClient { return sharepoint.NewClient(opts) }

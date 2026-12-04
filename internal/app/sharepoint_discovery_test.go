package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"snablr/internal/discovery"
	"snablr/internal/sharepoint"
	"snablr/pkg/logx"
)

func TestDiscoverSharePointMergesConfirmedHosts(t *testing.T) {
	// The confirmed farm answers its root web but has no search.
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_api/web" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer farm.Close()
	oldDiscover, oldProbe := discoverSharePointHostsFunc, probeSharePointHostFunc
	defer func() { discoverSharePointHostsFunc, probeSharePointHostFunc = oldDiscover, oldProbe }()
	discoverSharePointHostsFunc = func(context.Context, discovery.LDAPOptions, discovery.Logger) (discovery.SharePointDiscovery, error) {
		return discovery.SharePointDiscovery{DomainController: "127.0.0.1:9", Candidates: []discovery.SharePointCandidate{
			{Host: "portal.corp.example", Sources: []string{"dns", "spn"}},
			{Host: "spare01.corp.example", Sources: []string{"computer"}},
		}}, nil
	}
	var mu sync.Mutex
	var probed []string
	probeSharePointHostFunc = func(_ context.Context, host string, _ sharepoint.DialFunc, _ time.Duration) (sharepoint.Fingerprint, bool) {
		mu.Lock()
		probed = append(probed, host)
		mu.Unlock()
		if host == "portal.corp.example" {
			return sharepoint.Fingerprint{URL: farm.URL + "/", Version: "16.0"}, true
		}
		return sharepoint.Fingerprint{}, false
	}
	scan := sharePointConfig("http://other.corp.example/sites/x").Scan
	scan.DiscoverSharePoint = true
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	if len(probed) != 3 {
		t.Fatalf("probed %v, want the two candidates and the explicit host", probed)
	}
	// The confirmed farm has no search, so its root site is scanned
	// alongside the explicit URL.
	if got := strings.Join(scan.SharePoint, ","); got != "http://other.corp.example/sites/x,"+farm.URL {
		t.Fatalf("sites = %s", got)
	}
	if scan.SharePointDNS != "127.0.0.1:9" {
		t.Fatalf("DNS fallback = %q", scan.SharePointDNS)
	}
}

func TestValidateSharePointDiscovery(t *testing.T) {
	cfg := sharePointConfig()
	cfg.Scan.DiscoverSharePoint = true
	if err := validateScanConfig(cfg); err != nil {
		t.Fatalf("discovery with a password rejected: %v", err)
	}
	cfg.Scan.SMBAuth, cfg.Scan.Password, cfg.Scan.NTHash = "ntlm-hash", "", "8846f7eaee8fb117ad06bdd830b7586c"
	if err := validateScanConfig(cfg); err == nil || !strings.Contains(err.Error(), "needs a password") {
		t.Fatalf("discovery with an NT hash: %v", err)
	}
	if !sharePointOnly(cfg.Scan) {
		t.Fatal("discovery-only scan is not SharePoint-only")
	}
}

func TestDedupeSitesByIDKeepsOneAddressPerSite(t *testing.T) {
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case r.URL.Path == "/_api/site":
			_, _ = w.Write([]byte(`{"Id":"AAAA-root"}`))
		case r.URL.Path == "/sites/hr/_api/site":
			_, _ = w.Write([]byte(`{"Id":"BBBB-hr"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer farm.Close()
	alias := strings.Replace(farm.URL, "127.0.0.1", "localhost", 1)
	scan := sharePointConfig().Scan
	scan.SMBAuth, scan.Username, scan.Password = "null", "", ""
	got := dedupeSitesByID(context.Background(), []string{farm.URL, alias, alias + "/sites/hr", farm.URL + "/sites/unknown"}, scan, nil, logx.New("error"))
	if strings.Join(got, ",") != farm.URL+","+alias+"/sites/hr,"+farm.URL+"/sites/unknown" {
		t.Fatalf("deduplicated sites = %v", got)
	}
}

func TestDiscoverSharePointKeepsCredentialsOnConfirmedOrigins(t *testing.T) {
	// The rogue origin is probed without credentials, does not answer as
	// SharePoint, and must never see an Authorization header.
	var rogueRequests int
	var rogueMu sync.Mutex
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			rogueMu.Lock()
			rogueRequests++
			rogueMu.Unlock()
		}
		http.NotFound(w, r)
	}))
	defer rogue.Close()
	var farmURL string
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case "/_api/search/query":
			_, _ = w.Write([]byte(`{"PrimaryQueryResult":{"RelevantResults":{"RowCount":2,"TotalRows":2,"Table":{"Rows":[` +
				`{"Cells":[{"Key":"Path","Value":"` + rogue.URL + `/sites/elsewhere"}]},` +
				`{"Cells":[{"Key":"Path","Value":"` + farmURL + `/sites/team"}]}]}}}}`))
		case "/sites/team/_api/site":
			_, _ = w.Write([]byte(`{"Id":"team-id"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer farm.Close()
	farmURL = farm.URL
	oldDiscover, oldProbe := discoverSharePointHostsFunc, probeSharePointHostFunc
	defer func() { discoverSharePointHostsFunc, probeSharePointHostFunc = oldDiscover, oldProbe }()
	discoverSharePointHostsFunc = func(context.Context, discovery.LDAPOptions, discovery.Logger) (discovery.SharePointDiscovery, error) {
		return discovery.SharePointDiscovery{DomainController: "127.0.0.1:9", Candidates: []discovery.SharePointCandidate{
			{Host: "portal.corp.example", Sources: []string{"dns"}},
		}}, nil
	}
	probeSharePointHostFunc = func(_ context.Context, host string, _ sharepoint.DialFunc, _ time.Duration) (sharepoint.Fingerprint, bool) {
		if host == "portal.corp.example" {
			return sharepoint.Fingerprint{URL: farm.URL + "/", Version: "16.0"}, true
		}
		return sharepoint.Fingerprint{}, false
	}
	scan := sharePointConfig().Scan
	scan.SharePoint = nil
	scan.DiscoverSharePoint = true
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(scan.SharePoint, ","); got != farm.URL+","+farm.URL+"/sites/team" {
		t.Fatalf("sites = %s", got)
	}
	if rogueRequests != 0 {
		t.Fatalf("a search result on an unconfirmed origin got %d request(s) with credentials", rogueRequests)
	}
}

// A search result on another origin that answers as SharePoint without
// credentials (such as the web application's default address) is scanned.
func TestDiscoverSharePointScansSearchOriginThatIsSharePoint(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SPRequestGuid", "guid")
		if r.URL.Path == "/sites/finance/_api/site" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"finance-id"}`))
			return
		}
		if r.URL.Path == "/_api/web" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer other.Close()
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case "/_api/search/query":
			_, _ = w.Write([]byte(`{"PrimaryQueryResult":{"RelevantResults":{"RowCount":1,"TotalRows":1,"Table":{"Rows":[` +
				`{"Cells":[{"Key":"Path","Value":"` + other.URL + `/sites/finance"}]}]}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer farm.Close()
	stubSharePointDiscovery(t, nil, map[string]string{"portal.corp.example": farm.URL + "/"}, nil, nil)
	scan := sharePointConfig().Scan
	scan.SharePoint = nil
	scan.DiscoverSharePoint = true
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(scan.SharePoint, ","); got != farm.URL+","+other.URL+"/sites/finance" {
		t.Fatalf("sites = %s", got)
	}
}

// A DNS name outside the SharePoint name patterns that resolves to a
// confirmed server is probed, and the candidate's other common ports are
// tried where they accept a connection.
func TestDiscoverSharePointProbesAliasesAndPorts(t *testing.T) {
	var mu sync.Mutex
	var probed []string
	answers := map[string]string{
		"portal.corp.example":      "http://portal.corp.example/",
		"portal.corp.example:8080": "http://portal.corp.example:8080/",
		"alias.corp.example":       "http://alias.corp.example/",
	}
	dns := map[string][]string{
		"portal.corp.example": {"10.0.0.5"},
		"alias.corp.example":  {"10.0.0.5"},
		"files.corp.example":  {"10.0.0.9"},
	}
	open := map[string]bool{"portal.corp.example:8080": true}
	stubSharePointDiscovery(t, []string{"alias.corp.example", "files.corp.example", "portal.corp.example"}, map[string]string{"portal.corp.example": answers["portal.corp.example"]}, dns, open)
	probeSharePointHostFunc = func(_ context.Context, host string, _ sharepoint.DialFunc, _ time.Duration) (sharepoint.Fingerprint, bool) {
		mu.Lock()
		probed = append(probed, host)
		mu.Unlock()
		if url, ok := answers[host]; ok {
			return sharepoint.Fingerprint{URL: url}, true
		}
		return sharepoint.Fingerprint{}, false
	}
	scan := sharePointConfig().Scan
	scan.SharePoint = nil
	scan.DiscoverSharePoint = true
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	sort.Strings(probed)
	if got := strings.Join(probed, ","); got != "alias.corp.example,portal.corp.example,portal.corp.example:8080" {
		t.Fatalf("probed %s", got)
	}
}

// stubSharePointDiscovery replaces the directory, probe, port and DNS
// functions for one test: candidates maps each AD candidate host to the URL
// it answers as SharePoint on; a test can replace the probe after it.
func stubSharePointDiscovery(t *testing.T, dnsNames []string, candidates map[string]string, dns map[string][]string, open map[string]bool) {
	t.Helper()
	oldDiscover, oldProbe, oldOrigin, oldPort, oldLookup := discoverSharePointHostsFunc, probeSharePointHostFunc, probeSharePointOriginFunc, sharePointPortOpenFunc, sharePointLookupFunc
	t.Cleanup(func() {
		discoverSharePointHostsFunc, probeSharePointHostFunc, probeSharePointOriginFunc, sharePointPortOpenFunc, sharePointLookupFunc = oldDiscover, oldProbe, oldOrigin, oldPort, oldLookup
	})
	discoverSharePointHostsFunc = func(context.Context, discovery.LDAPOptions, discovery.Logger) (discovery.SharePointDiscovery, error) {
		result := discovery.SharePointDiscovery{DomainController: "127.0.0.1:9", DNSNames: dnsNames}
		for host := range candidates {
			result.Candidates = append(result.Candidates, discovery.SharePointCandidate{Host: host, Sources: []string{"dns"}})
		}
		return result, nil
	}
	probeSharePointHostFunc = func(_ context.Context, host string, _ sharepoint.DialFunc, _ time.Duration) (sharepoint.Fingerprint, bool) {
		if url, ok := candidates[host]; ok {
			return sharepoint.Fingerprint{URL: url}, true
		}
		return sharepoint.Fingerprint{}, false
	}
	sharePointPortOpenFunc = func(_ context.Context, _ sharepoint.DialFunc, address string, _ time.Duration) bool {
		return open[address]
	}
	sharePointLookupFunc = func(string, string) sharepoint.LookupFunc {
		return func(_ context.Context, host string) ([]string, error) {
			if addrs, ok := dns[host]; ok {
				return addrs, nil
			}
			return []string{host}, nil
		}
	}
}

// A search result under the web application's default address is scanned
// under the confirmed address only when that address reaches the same site
// collection: another web application's root keeps its own address.
func TestDiscoverSharePointRewritesSearchResultsBySiteID(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SPRequestGuid", "guid")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case "/_api/site":
			_, _ = w.Write([]byte(`{"Id":"other-root"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer other.Close()
	var farmURL string
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		alias := strings.Replace(farmURL, "127.0.0.1", "localhost", 1)
		switch r.URL.Path {
		case "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case "/_api/site":
			_, _ = w.Write([]byte(`{"Id":"farm-root"}`))
		case "/sites/team/_api/site":
			_, _ = w.Write([]byte(`{"Id":"team-id"}`))
		case "/_api/search/query":
			_, _ = w.Write([]byte(`{"PrimaryQueryResult":{"RelevantResults":{"RowCount":3,"TotalRows":3,"Table":{"Rows":[` +
				`{"Cells":[{"Key":"Path","Value":"` + alias + `/sites/locked"},{"Key":"SiteId","Value":"locked-id"}]},` +
				`{"Cells":[{"Key":"Path","Value":"` + alias + `/sites/team"},{"Key":"SiteId","Value":"{TEAM-ID}"}]},` +
				`{"Cells":[{"Key":"Path","Value":"` + other.URL + `/"},{"Key":"SiteId","Value":"other-root"}]}]}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer farm.Close()
	farmURL = farm.URL
	stubSharePointDiscovery(t, nil, map[string]string{"portal.corp.example": farm.URL + "/"}, nil, nil)
	scan := sharePointConfig().Scan
	scan.SharePoint = nil
	scan.DiscoverSharePoint = true
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	// The alias is proven to be the farm by /sites/team, so /sites/locked,
	// whose ID the account cannot read, moves to the farm address too.
	if got := strings.Join(scan.SharePoint, ","); got != farm.URL+","+farm.URL+"/sites/locked,"+farm.URL+"/sites/team,"+other.URL {
		t.Fatalf("sites = %s", got)
	}
}

// An unreadable site under an address that is another name for an earlier
// web application is scanned once, under the earlier address.
func TestDedupeSitesByIDFoldsUnreadableSitesOfTheSameWebApplication(t *testing.T) {
	farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case "/_api/site":
			_, _ = w.Write([]byte(`{"Id":"AAAA-root"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"-2147024891, System.UnauthorizedAccessException"}}`))
		}
	}))
	defer farm.Close()
	alias := strings.Replace(farm.URL, "127.0.0.1", "localhost", 1)
	scan := sharePointConfig().Scan
	scan.SMBAuth, scan.Username, scan.Password = "null", "", ""
	got := dedupeSitesByID(context.Background(), []string{farm.URL, alias, alias + "/sites/locked", farm.URL + "/sites/locked", alias + "/sites/other"}, scan, nil, logx.New("error"))
	if strings.Join(got, ",") != farm.URL+","+farm.URL+"/sites/locked,"+farm.URL+"/sites/other" {
		t.Fatalf("deduplicated sites = %v", got)
	}
}

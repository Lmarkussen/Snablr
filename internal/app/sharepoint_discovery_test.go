package app

import (
	"context"
	"net/http"
	"net/http/httptest"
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

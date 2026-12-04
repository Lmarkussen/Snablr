package app

import (
	"strings"
	"testing"

	"snablr/internal/config"
	"snablr/internal/sharepoint"
)

func sharePointConfig(sites ...string) config.Config {
	cfg := config.Default()
	cfg.Scan.SharePoint = sites
	cfg.Scan.Username, cfg.Scan.Password = "user", "pw"
	return cfg
}

func TestValidateSharePointTargets(t *testing.T) {
	if err := validateScanConfig(sharePointConfig("http://intranet", "http://intranet/sites/hr")); err != nil {
		t.Fatalf("valid SharePoint scan rejected: %v", err)
	}
	if err := validateScanConfig(sharePointConfig("intranet")); err == nil || !strings.Contains(err.Error(), "--sharepoint") {
		t.Fatalf("URL without scheme: %v", err)
	}
	cfg := sharePointConfig("http://intranet")
	cfg.Scan.SMBAuth, cfg.Scan.Password, cfg.Scan.KerberosCCache = "kerberos", "", "/tmp/cc"
	if err := validateSharePointTargets(cfg.Scan); err != nil {
		t.Fatalf("Kerberos rejected for SharePoint: %v", err)
	}
	cfg = sharePointConfig()
	versions := 3
	cfg.Scan.SharePointVersions = &versions
	if err := validateScanConfig(cfg); err == nil {
		t.Fatal("--sharepoint-versions accepted without --sharepoint")
	}
	cfg = sharePointConfig("http://intranet")
	cfg.Scan.SMBAuth, cfg.Scan.Username, cfg.Scan.Password = "null", "", ""
	if err := validateScanConfig(cfg); err != nil {
		t.Fatalf("anonymous SharePoint scan without SMB targets rejected: %v", err)
	}
}

func TestSharePointHostsGroupByOrigin(t *testing.T) {
	scan := sharePointConfig("http://B/sites/x", "http://a", "http://a/sites/hr", "https://a").Scan
	var hosts []string
	for _, h := range sharePointHosts(scan) {
		if h.Source != "sharepoint" {
			t.Fatalf("source = %q", h.Source)
		}
		hosts = append(hosts, h.Host)
	}
	if got := strings.Join(hosts, ","); got != "http://a,http://b,https://a" {
		t.Fatalf("hosts = %s", got)
	}
	if !sharePointOnly(scan) {
		t.Fatal("scan without SMB targets is not SharePoint-only")
	}
	scan.Targets = []string{"fileserver"}
	if sharePointOnly(scan) {
		t.Fatal("scan with SMB targets is SharePoint-only")
	}
}

func TestNewScanClientForHostPicksSharePointClient(t *testing.T) {
	var got sharepoint.Options
	old := newSharePointClientFunc
	defer func() { newSharePointClientFunc = old }()
	newSharePointClientFunc = func(opts sharepoint.Options) scanClient { got = opts; return &sensitiveShareClient{} }
	scan := sharePointConfig("http://a/sites/hr", "http://b", "http://A").Scan
	scan.Stealth = true
	newScanClientForHost("http://a", scan)
	if strings.Join(got.Sites, ",") != "http://a/sites/hr,http://A" || got.MaxVersions != sharepoint.DefaultMaxVersions || got.UserAgent == "" {
		t.Fatalf("SharePoint client options = %+v", got)
	}
	if _, ok := newScanClientForHost("fileserver", scan).(*sensitiveShareClient); ok {
		t.Fatal("SMB host got the SharePoint client")
	}
}

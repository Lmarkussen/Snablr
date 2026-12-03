package app

import (
	"context"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"snablr/internal/config"
	"snablr/internal/scanner"
	"snablr/internal/sharepoint"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// siteListClient serves each configured site as a share holding one file and
// records the sites walked.
type siteListClient struct {
	sites  []string
	mu     *sync.Mutex
	walked *[]string
}

func (*siteListClient) SetMaxReadSize(int64)                               {}
func (*siteListClient) SetOperationContext(context.Context, time.Duration) {}
func (*siteListClient) Close() error                                       { return nil }
func (*siteListClient) ConnectWithAuth(string, smb.Auth) error             { return nil }
func (c *siteListClient) ListShares() ([]smb.ShareInfo, error) {
	var shares []smb.ShareInfo
	for _, site := range c.sites {
		u, _ := url.Parse(site)
		shares = append(shares, smb.ShareInfo{Name: u.Path, Type: "sharepoint-site"})
	}
	return shares, nil
}
func (c *siteListClient) WalkShareWithOptions(share string, _ smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	c.mu.Lock()
	*c.walked = append(*c.walked, share)
	c.mu.Unlock()
	return fn(smb.RemoteFile{Host: "http://sp.example.test", Share: share, Path: "Docs/readme.txt", Name: "readme.txt", Extension: ".txt", Size: 5, ModifiedAt: time.Unix(1000, 0).UTC()})
}
func (c *siteListClient) ReadFilePrefix(share, path string, _ int64) ([]byte, error) {
	return c.ReadFile(share, path)
}
func (*siteListClient) ReadFile(string, string) ([]byte, error) { return []byte("hello"), nil }

// A rerun that adds a site on a web application whose sites all completed
// scans the new site; the completed one is reused.
func TestRerunScansNewSiteOnCompletedOrigin(t *testing.T) {
	origPreflight, origWriter, origClient := runScanPreflightFunc, newOutputWriterFunc, newSharePointClientFunc
	defer func() {
		runScanPreflightFunc, newOutputWriterFunc, newSharePointClientFunc = origPreflight, origWriter, origClient
	}()
	runScanPreflightFunc = func(context.Context, config.Config, bool, *logx.Logger) error { return nil }
	newOutputWriterFunc = func(config.OutputConfig) (scanner.FindingSink, error) { return noopSink{}, nil }
	var mu sync.Mutex
	var walked []string
	newSharePointClientFunc = func(opts sharepoint.Options) scanClient {
		return &siteListClient{sites: opts.Sites, mu: &mu, walked: &walked}
	}
	out := t.TempDir()
	run := func(sites ...string) []string {
		mu.Lock()
		walked = nil
		mu.Unlock()
		if err := RunScan(context.Background(), ScanOptions{
			Username:          "user",
			Password:          "pass",
			SharePoint:        sites,
			NoTUI:             true,
			SQLiteStateFile:   filepath.Join(out, "rerun.db"),
			ScannedTargetsOut: filepath.Join(out, "scanned_targets.txt"),
		}); err != nil {
			t.Fatalf("RunScan(%v): %v", sites, err)
		}
		mu.Lock()
		defer mu.Unlock()
		got := append([]string{}, walked...)
		sort.Strings(got)
		return got
	}
	if got := strings.Join(run("http://sp.example.test/sites/a"), ","); got != "/sites/a" {
		t.Fatalf("first run walked %s", got)
	}
	if got := strings.Join(run("http://sp.example.test/sites/a", "http://sp.example.test/sites/b"), ","); got != "/sites/b" {
		t.Fatalf("rerun walked %q, want the new site only", got)
	}
}

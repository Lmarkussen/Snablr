package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"snablr/internal/config"
	"snablr/internal/discovery"
	"snablr/internal/sharepoint"
	"snablr/pkg/logx"
)

func TestValidateSharePointOnline(t *testing.T) {
	t.Setenv("SNABLR_SHAREPOINT_TOKEN", "")
	online := "https://contoso.sharepoint.com/sites/hr"
	cases := []struct {
		name   string
		scan   config.ScanConfig
		errHas string
	}{
		{"on-prem only", config.ScanConfig{SharePoint: []string{"http://intranet"}}, ""},
		{"token without online site", config.ScanConfig{SharePoint: []string{"http://intranet"}, SharePointToken: "x"}, "for SharePoint Online"},
		{"no sign-in", config.ScanConfig{SharePoint: []string{online}}, "needs a sign-in"},
		{"both", config.ScanConfig{SharePoint: []string{online}, SharePointToken: "x", SharePointDeviceCode: true}, "either"},
		{"token", config.ScanConfig{SharePoint: []string{online}, SharePointToken: "x"}, ""},
		{"device code", config.ScanConfig{SharePoint: []string{online}, SharePointDeviceCode: true}, ""},
	}
	for _, tc := range cases {
		err := validateSharePointOnline(tc.scan)
		if (tc.errHas == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.errHas)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.errHas)
		}
	}
	t.Setenv("SNABLR_SHAREPOINT_TOKEN", "from-env")
	if err := validateSharePointOnline(config.ScanConfig{SharePoint: []string{online}}); err != nil {
		t.Fatalf("token in the environment: %v", err)
	}
}

func TestValidateScanConfigSharePointOnlineOnly(t *testing.T) {
	t.Setenv("SNABLR_SHAREPOINT_TOKEN", "")
	cfg := config.Default()
	cfg.Scan.SharePoint = []string{"https://contoso.sharepoint.com/sites/hr"}
	cfg.Scan.SharePointDeviceCode = true
	if err := validateScanConfig(cfg); err != nil {
		t.Fatalf("an Online-only scan needs no SMB credentials: %v", err)
	}
	if scanNeedsPassword(config.ScanConfig{Username: "someone", SharePoint: cfg.Scan.SharePoint}) {
		t.Fatal("an Online-only scan prompted for a password")
	}
	cfg.Scan.SharePoint = append(cfg.Scan.SharePoint, "http://intranet")
	if err := validateScanConfig(cfg); err == nil {
		t.Fatal("an on-prem site was accepted without credentials")
	}
}

func TestReadSharePointToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(" from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SNABLR_SHAREPOINT_TOKEN", "from-env")
	for value, want := range map[string]string{"inline": "inline", "@" + path: "from-file", "": "from-env"} {
		if got, err := readSharePointToken(value); err != nil || got != want {
			t.Errorf("readSharePointToken(%q) = %q, %v", value, got, err)
		}
	}
	if _, err := readSharePointToken("@" + path + ".missing"); err == nil {
		t.Fatal("a missing token file was accepted")
	}
}

func TestNewScanClientForHostOnlineUsesTokens(t *testing.T) {
	old, oldTokens := newSharePointClientFunc, sharePointTokens
	defer func() { newSharePointClientFunc, sharePointTokens = old, oldTokens }()
	var got []sharepoint.Options
	newSharePointClientFunc = func(opts sharepoint.Options) scanClient {
		got = append(got, opts)
		return sharepoint.NewClient(opts)
	}
	sharePointTokens = testTokens{}
	scan := config.ScanConfig{SharePoint: []string{"https://contoso.sharepoint.com/sites/hr", "http://intranet/sites/it"}, DomainController: "192.0.2.1"}
	newScanClientForHost("https://contoso.sharepoint.com", scan)
	newScanClientForHost("http://intranet", scan)
	if got[0].Tokens == nil || got[0].Dial != nil || len(got[0].Sites) != 1 {
		t.Fatalf("Online client options: %+v", got[0])
	}
	if got[1].Tokens != nil || got[1].Dial == nil {
		t.Fatalf("on-prem client options: %+v", got[1])
	}
}

type testTokens struct{}

func (testTokens) Token(_ context.Context, resource string) (string, error) {
	claims, _ := json.Marshal(map[string]any{"aud": resource, "upn": "reader@contoso.example"})
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig", nil
}

// rewriteTransport sends every request to a test server.
type rewriteTransport struct{ target *url.URL }

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("X-Original-Host", req.URL.Host)
	req.URL.Scheme, req.URL.Host = r.target.Scheme, r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func TestPrepareSharePointOnline(t *testing.T) {
	var throttled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("%s without a token", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/_api/web":
			_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
		case r.URL.Path == "/_api/search/query":
			_, _ = w.Write([]byte(`{"PrimaryQueryResult":{"RelevantResults":{"RowCount":1,"TotalRows":1,"Table":{"Rows":[{"Cells":[{"Key":"Path","Value":"https://contoso.sharepoint.com/sites/search"}]}]}}}}`))
		case r.URL.Path == "/v1.0/me/memberOf/microsoft.graph.group":
			if !throttled {
				throttled = true
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if r.URL.Query().Get("page") == "" {
				_, _ = w.Write([]byte(`{"value":[{"id":"team1","groupTypes":["Unified"]},{"id":"security","groupTypes":[]}],"@odata.nextLink":"` + graphBaseURL + `/me/memberOf/microsoft.graph.group?page=2"}`))
				return
			}
			_, _ = w.Write([]byte(`{"value":[{"id":"team2","groupTypes":["Unified"]}]}`))
		case r.URL.Path == "/v1.0/groups/team1/sites/root":
			_, _ = w.Write([]byte(`{"webUrl":"https://contoso.sharepoint.com/sites/team1"}`))
		case r.URL.Path == "/v1.0/groups/team2/sites/root":
			_, _ = w.Write([]byte(`{"webUrl":"https://fabrikam.sharepoint.com/sites/guest"}`))
		case r.URL.Path == "/v1.0/groups/security/sites/root":
			t.Error("a security group's site was requested")
		case r.URL.Path == "/v1.0/me/followedSites":
			_, _ = w.Write([]byte(`{"value":[{"webUrl":"https://contoso.sharepoint.com/sites/followed"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	oldTransport, oldGraph, oldDevice, oldOut, oldTokens := onlineTransport, graphBaseURL, sharePointDeviceCodeFunc, sharePointDeviceCodeOutput, sharePointTokens
	defer func() {
		onlineTransport, graphBaseURL, sharePointDeviceCodeFunc, sharePointDeviceCodeOutput, sharePointTokens = oldTransport, oldGraph, oldDevice, oldOut, oldTokens
	}()
	onlineTransport = rewriteTransport{target: target}
	graphBaseURL = server.URL + "/v1.0"
	var tenant string
	sharePointDeviceCodeFunc = func(_ context.Context, t string, show func(string)) (sharepoint.TokenSource, error) {
		tenant = t
		show("enter CODE123")
		return testTokens{}, nil
	}
	var out bytes.Buffer
	sharePointDeviceCodeOutput = &out

	scan := config.ScanConfig{SharePoint: []string{"https://contoso.sharepoint.com/sites/named"}, SharePointDeviceCode: true}
	if err := prepareSharePointOnline(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	if tenant != "contoso.onmicrosoft.com" || !strings.Contains(out.String(), "enter CODE123") {
		t.Fatalf("tenant %q, output %q", tenant, out.String())
	}
	if scan.Username != "reader@contoso.example" || sharePointTokens == nil {
		t.Fatalf("username %q, tokens %v", scan.Username, sharePointTokens)
	}
	sites := append([]string{}, scan.SharePoint...)
	sort.Strings(sites)
	want := []string{
		"https://contoso.sharepoint.com/sites/followed",
		"https://contoso.sharepoint.com/sites/named",
		"https://contoso.sharepoint.com/sites/search",
		"https://contoso.sharepoint.com/sites/team1",
	}
	if strings.Join(sites, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sites:\n%s", strings.Join(sites, "\n"))
	}
}

func TestDiscoverSharePointKeepsOnlineSites(t *testing.T) {
	oldDiscover, oldProbe := discoverSharePointHostsFunc, probeSharePointHostFunc
	defer func() { discoverSharePointHostsFunc, probeSharePointHostFunc = oldDiscover, oldProbe }()
	discoverSharePointHostsFunc = func(context.Context, discovery.LDAPOptions, discovery.Logger) (discovery.SharePointDiscovery, error) {
		return discovery.SharePointDiscovery{DomainController: "127.0.0.1:9"}, nil
	}
	var probed []string
	probeSharePointHostFunc = func(_ context.Context, host string, _ sharepoint.DialFunc, _ time.Duration) (sharepoint.Fingerprint, bool) {
		probed = append(probed, host)
		return sharepoint.Fingerprint{}, false
	}
	scan := config.ScanConfig{SharePoint: []string{"https://contoso.sharepoint.com/sites/hr", "http://intranet.corp.example/sites/it"}, DiscoverSharePoint: true}
	if err := discoverSharePoint(context.Background(), &scan, logx.New("error")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(probed, ",") != "intranet.corp.example" {
		t.Fatalf("probed %v: SharePoint Online hosts go to Active Directory discovery", probed)
	}
	if strings.Join(scan.SharePoint, ",") != "http://intranet.corp.example/sites/it,https://contoso.sharepoint.com/sites/hr" {
		t.Fatalf("sites = %v", scan.SharePoint)
	}
}

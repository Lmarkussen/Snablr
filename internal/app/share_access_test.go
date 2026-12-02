package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snablr/internal/config"
	"snablr/internal/metrics"
	"snablr/internal/rules"
	"snablr/internal/scanner"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// refusedListClient refuses the share list, as Windows does for a null
// session, and exposes only the shares in readable to direct connections.
type refusedListClient struct {
	sensitiveShareClient
	readable    map[string]bool
	listErr     error
	triedNames  []string
	sessionKind string
}

func (c *refusedListClient) ListShares() ([]smb.ShareInfo, error) { return nil, c.listErr }
func (c *refusedListClient) SessionKind() string                  { return c.sessionKind }
func (c *refusedListClient) ListSharesFiltered(opts smb.ShareListOptions) ([]smb.ShareInfo, []string, error) {
	if len(opts.Names) == 0 {
		return nil, nil, c.listErr
	}
	c.triedNames = append([]string(nil), opts.Names...)
	var shares []smb.ShareInfo
	for _, name := range opts.Names {
		if c.readable[strings.ToLower(name)] && (opts.Allow == nil || opts.Allow(name)) {
			shares = append(shares, smb.ShareInfo{Name: name, Type: "disk"})
		}
	}
	return shares, nil, nil
}

func credentialFreeScanConfig(mode string) config.Config {
	cfg := config.Default()
	cfg.Scan.SMBAuth = mode
	cfg.Scan.Targets = []string{"fileserver.example.test"}
	cfg.Scan.WorkerCount = 2
	return cfg
}

func scanHostForTest(t *testing.T, cfg config.Config, client scanClient) []scanner.Finding {
	t.Helper()
	oldClient := newScanClientFunc
	t.Cleanup(func() { newScanClientFunc = oldClient })
	newScanClientFunc = func() scanClient { return client }
	manager, issues, err := rules.LoadManager([]string{filepath.Join("..", "..", "configs", "rules", "default")}, false, rules.ManagerOptions{})
	if err != nil || len(issues) > 0 {
		t.Fatalf("load rules: %v %v", err, issues)
	}
	sink := &collectingSink{}
	recorder := metrics.NewCollector()
	engine := scanner.NewEngine(scanner.Options{Recorder: recorder, MaxFileSizeBytes: cfg.Scan.MaxFileSize, MaxReadBytes: scanReadLimit(cfg)}, manager, sink, logx.New("error"))
	if err := scanHost(context.Background(), "fileserver.example.test", "test", nil, nil, nil, "ctx", "semantics", false, recorder, cfg, engine, sink, nil, logx.New("error")); err != nil {
		t.Fatalf("scanHost: %v", err)
	}
	return sink.findings
}

func shareAccessFindings(findings []scanner.Finding) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if f.RuleID == scanner.CredentialFreeShareRuleID {
			out = append(out, f)
		}
	}
	return out
}

func TestNullSessionGuessesSharesWhenListRefused(t *testing.T) {
	client := &refusedListClient{
		sensitiveShareClient: sensitiveShareClient{files: map[string][]byte{"readme.txt": []byte("hello\n")}, order: []string{"readme.txt"}},
		readable:             map[string]bool{"felles": true},
		listErr:              errors.New("list shares: open srvsvc: permission denied"),
		sessionKind:          smb.SessionNull,
	}
	findings := scanHostForTest(t, credentialFreeScanConfig("null"), client)

	if len(client.triedNames) != len(builtinShareGuesses) {
		t.Fatalf("tried %d share names, want the %d built-in names", len(client.triedNames), len(builtinShareGuesses))
	}
	got := shareAccessFindings(findings)
	if len(got) != 1 {
		t.Fatalf("want one share finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Share != "Felles" || !f.Actionable || f.Severity != "high" {
		t.Fatalf("unexpected finding: share=%q actionable=%v severity=%q", f.Share, f.Actionable, f.Severity)
	}
	for _, want := range []string{"null session", "server granted: null session", "found by guessing its name"} {
		if !strings.Contains(f.Context, want) {
			t.Fatalf("context %q lacks %q", f.Context, want)
		}
	}
}

func TestGuestScanReportsListedShares(t *testing.T) {
	client := &sensitiveShareClient{files: map[string][]byte{"a.txt": []byte("x\n")}, order: []string{"a.txt"}}
	findings := scanHostForTest(t, credentialFreeScanConfig("guest"), client)
	got := shareAccessFindings(findings)
	if len(got) != 1 || got[0].Share != "felles" || !strings.Contains(got[0].Context, "guest logon") || !strings.Contains(got[0].Context, "listed by the host") {
		t.Fatalf("unexpected share findings: %+v", got)
	}
}

func TestAuthenticatedScanReportsNoShareAccessFinding(t *testing.T) {
	client := &sensitiveShareClient{files: map[string][]byte{"a.txt": []byte("x\n")}, order: []string{"a.txt"}}
	cfg := config.Default()
	cfg.Scan.Username, cfg.Scan.Password, cfg.Scan.WorkerCount = "user", "password", 2
	if got := shareAccessFindings(scanHostForTest(t, cfg, client)); len(got) != 0 {
		t.Fatalf("authenticated scan reported share access: %+v", got)
	}
}

func TestShareGuessingNeedsAccessDenied(t *testing.T) {
	client := &refusedListClient{listErr: errors.New("list shares: connection reset")}
	_, _, tried, err := guessShareCandidates(client, credentialFreeScanConfig("null").Scan, client.listErr)
	if tried != 0 || err != nil {
		t.Fatalf("guessed after a non-permission failure: tried=%d err=%v", tried, err)
	}
}

func TestShareGuessNames(t *testing.T) {
	scan := credentialFreeScanConfig("password").Scan
	if names, _ := shareGuessNames(scan); names != nil {
		t.Fatal("authenticated scan guesses share names")
	}
	scan.SMBAuth = "null"
	if names, _ := shareGuessNames(scan); len(names) != len(builtinShareGuesses) {
		t.Fatalf("null scan guesses %d names", len(names))
	}
	scan.Stealth = true
	if names, _ := shareGuessNames(scan); names != nil {
		t.Fatal("stealth scan guesses without a wordlist")
	}
	path := filepath.Join(t.TempDir(), "shares.txt")
	if err := os.WriteFile(path, []byte("\ufeff# comment\nFelles\n\n felles \nScans$\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scan.ShareWordlist = path
	names, err := shareGuessNames(scan)
	if err != nil || strings.Join(names, ",") != "Felles,Scans$" {
		t.Fatalf("wordlist names = %v, %v", names, err)
	}
	empty := filepath.Join(t.TempDir(), "empty.txt")
	_ = os.WriteFile(empty, []byte("# nothing\n"), 0o600)
	if _, err := loadShareWordlist(empty); err == nil {
		t.Fatal("empty wordlist accepted")
	}
}

func TestBuiltinShareGuessesAreUniqueAndUsable(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range builtinShareGuesses {
		key := strings.ToLower(name)
		if seen[key] {
			t.Fatalf("duplicate share name %q", name)
		}
		seen[key] = true
		if strings.ContainsAny(name, `\/ `) || smb.IsAdministrativeShare(name) {
			t.Fatalf("unusable share name %q", name)
		}
	}
}

func TestValidateCredentialFreeScan(t *testing.T) {
	ok := func(mode string, edit func(*config.Config)) error {
		cfg := credentialFreeScanConfig(mode)
		edit(&cfg)
		return validateScanConfig(cfg)
	}
	for _, mode := range []string{"null", "guest"} {
		if err := ok(mode, func(*config.Config) {}); err != nil {
			t.Fatalf("%s scan with targets rejected: %v", mode, err)
		}
		if err := ok(mode, func(c *config.Config) { c.Scan.Targets = nil }); err == nil || !strings.Contains(err.Error(), "needs targets") {
			t.Fatalf("%s scan without targets: %v", mode, err)
		}
		if err := ok(mode, func(c *config.Config) { c.Scan.DiscoverDFS = true }); err == nil {
			t.Fatalf("%s scan with DFS discovery accepted", mode)
		}
		if err := ok(mode, func(c *config.Config) { c.Scan.Password = "x" }); err == nil {
			t.Fatalf("%s scan with a password accepted", mode)
		}
		if err := ok(mode, func(c *config.Config) { c.Scan.ShareWordlist = filepath.Join(t.TempDir(), "missing") }); err == nil {
			t.Fatalf("%s scan with a missing wordlist accepted", mode)
		}
	}
	if err := ok("null", func(c *config.Config) { c.Scan.Username = "someone" }); err == nil {
		t.Fatal("null session with a user name accepted")
	}
	if err := ok("guest", func(c *config.Config) { c.Scan.Username = "nobody" }); err != nil {
		t.Fatalf("guest scan with a user name rejected: %v", err)
	}
	cfg := credentialFreeScanConfig("password")
	cfg.Scan.Username, cfg.Scan.Password, cfg.Scan.ShareWordlist = "user", "pw", "shares.txt"
	if err := validateScanConfig(cfg); err == nil {
		t.Fatal("--share-wordlist accepted for an authenticated scan")
	}
}

func TestCredentialFreeAuthAndPreflight(t *testing.T) {
	auth, err := smbAuthForHost("h", credentialFreeScanConfig("null").Scan)
	if err != nil || auth.Mode != smb.AuthModeNull || auth.Username != "" {
		t.Fatalf("null auth = %+v, %v", auth, err)
	}
	auth, err = smbAuthForHost("h", credentialFreeScanConfig("guest").Scan)
	if err != nil || auth.Mode != smb.AuthModeGuest || auth.Username != smb.DefaultGuestUser || auth.Password != "" {
		t.Fatalf("guest auth = %+v, %v", auth, err)
	}
	if v := scanPreflightValidators(credentialFreeScanConfig("null"), logx.New("error")); len(v) != 0 {
		t.Fatalf("null scan runs %d credential preflight checks", len(v))
	}
	if scanNeedsPassword(credentialFreeScanConfig("guest").Scan) {
		t.Fatal("guest scan prompts for a password")
	}
}

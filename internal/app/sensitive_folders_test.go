package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"snablr/internal/config"
	"snablr/internal/metrics"
	"snablr/internal/rules"
	"snablr/internal/scanner"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// sensitiveShareClient lists a synthetic share with a child welfare folder.
type sensitiveShareClient struct {
	files map[string][]byte
	order []string
}

func (c *sensitiveShareClient) SetMaxReadSize(int64)                               {}
func (c *sensitiveShareClient) SetOperationContext(context.Context, time.Duration) {}
func (c *sensitiveShareClient) Close() error                                       { return nil }
func (c *sensitiveShareClient) ConnectWithAuth(string, smb.Auth) error             { return nil }
func (c *sensitiveShareClient) ListShares() ([]smb.ShareInfo, error) {
	return []smb.ShareInfo{{Name: "felles"}}, nil
}
func (c *sensitiveShareClient) WalkShareWithOptions(_ string, _ smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	for _, name := range c.order {
		if err := fn(smb.RemoteFile{
			Host: "fileserver.example.test", Share: "felles", Path: name, Name: filepath.Base(name),
			Extension: filepath.Ext(name), Size: int64(len(c.files[name])), ModifiedAt: time.Unix(1000, 0).UTC(),
		}); err != nil {
			return err
		}
	}
	return nil
}
func (c *sensitiveShareClient) ReadFilePrefix(share, path string, limit int64) ([]byte, error) {
	return c.ReadFile(share, path)
}
func (c *sensitiveShareClient) ReadFile(_ string, path string) ([]byte, error) {
	data, ok := c.files[strings.ReplaceAll(path, `\`, "/")]
	if !ok {
		return nil, errors.New("not found")
	}
	return data, nil
}

type collectingSink struct {
	mu       sync.Mutex
	findings []scanner.Finding
}

func (s *collectingSink) WriteFinding(f scanner.Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = append(s.findings, f)
	return nil
}
func (s *collectingSink) Close() error { return nil }

func TestScanReportsSensitiveFolderOncePerShare(t *testing.T) {
	client := &sensitiveShareClient{files: map[string][]byte{}}
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("Oppvekst/Barnevern/Saker/sak-%02d.txt", i)
		client.files[name] = []byte("Møtenotat.\n")
		client.order = append(client.order, name)
	}
	client.files["Oppvekst/Barnevern/Saker/sak-99.txt"] = []byte("Notat\nFødselsnummer: SYNTETISK-04\n")
	client.order = append(client.order, "Oppvekst/Barnevern/Saker/sak-99.txt", "Økonomi/budsjett.txt")
	client.files["Økonomi/budsjett.txt"] = []byte("Budsjett 2025\n")

	oldClient := newScanClientFunc
	defer func() { newScanClientFunc = oldClient }()
	newScanClientFunc = func() scanClient { return client }

	cfg := config.Default()
	cfg.Scan.Username = "user"
	cfg.Scan.Password = "password"
	cfg.Scan.WorkerCount = 4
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

	var summaries, caseFiles, other []scanner.Finding
	for _, finding := range sink.findings {
		switch {
		case finding.RuleID == "path.sensitive_child_welfare_folder":
			summaries = append(summaries, finding)
		case finding.Category == "sensitive-personal-data" && finding.FilePath == "Oppvekst/Barnevern/Saker/sak-99.txt":
			caseFiles = append(caseFiles, finding)
		case finding.Category == "sensitive-personal-data":
			other = append(other, finding)
		}
	}
	if len(summaries) != 1 {
		t.Fatalf("want one folder summary, got %d", len(summaries))
	}
	if summaries[0].FilePath != "Oppvekst/Barnevern" || !strings.HasPrefix(summaries[0].Context, "31 files below Oppvekst/Barnevern; first 20:") || !summaries[0].Actionable {
		t.Fatalf("unexpected summary: path=%q actionable=%v context=%q", summaries[0].FilePath, summaries[0].Actionable, summaries[0].Context)
	}
	if len(caseFiles) != 1 || caseFiles[0].Severity != "critical" || !caseFiles[0].Actionable {
		t.Fatalf("want the case file reported on its own: %+v", caseFiles)
	}
	if len(other) != 0 {
		t.Fatalf("other files in the folder must not be reported one by one: %+v", other)
	}
}

package app

import (
	"context"
	"path/filepath"
	"sort"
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

// caseSensitiveClient serves a share where two files differ only in case,
// as a case-sensitive Samba share can.
type caseSensitiveClient struct {
	trailingStatusClient
	mu    sync.Mutex
	reads []string
}

func (c *caseSensitiveClient) WalkShareWithOptions(_ string, _ smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	for _, name := range []string{"Config.txt", "config.txt"} {
		if err := fn(smb.RemoteFile{Host: "fileserver.example.test", Share: "share", Path: name, Name: name, Extension: ".txt", Size: 40, ModifiedAt: time.Unix(1000, 0).UTC()}); err != nil {
			return err
		}
	}
	return nil
}

func (c *caseSensitiveClient) ReadFile(_ string, path string) ([]byte, error) {
	c.mu.Lock()
	c.reads = append(c.reads, path)
	c.mu.Unlock()
	return []byte("AdminPassword=Synthetic-Case-123!\n"), nil
}

func (c *caseSensitiveClient) ReadFilePrefix(share, path string, _ int64) ([]byte, error) {
	return c.ReadFile(share, path)
}

// Files whose paths differ only in case are both planned and read.
func TestScanHostReadsFilesThatDifferOnlyInCase(t *testing.T) {
	client := &caseSensitiveClient{}
	oldClient := newScanClientFunc
	defer func() { newScanClientFunc = oldClient }()
	newScanClientFunc = func() scanClient { return client }

	cfg := config.Default()
	cfg.Scan.Username = "user"
	cfg.Scan.Password = "password"
	cfg.Scan.WorkerCount = 1
	manager, _, err := rules.LoadManager([]string{filepath.Join("..", "..", "configs", "rules", "default")}, false, rules.ManagerOptions{})
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	sink := &collectingFindingSink{}
	recorder := metrics.NewCollector()
	engine := scanner.NewEngine(scanner.Options{Recorder: recorder, MaxFileSizeBytes: cfg.Scan.MaxFileSize, MaxReadBytes: scanReadLimit(cfg)}, manager, sink, logx.New("error"))
	if err := scanHost(context.Background(), "fileserver.example.test", "test", nil, nil, nil, "ctx", "semantics", false, recorder, cfg, engine, sink, nil, logx.New("error")); err != nil {
		t.Fatalf("scanHost: %v", err)
	}
	sort.Strings(client.reads)
	if got := strings.Join(client.reads, ","); got != "Config.txt,config.txt" {
		t.Fatalf("read %q, want both files", got)
	}
}

type collectingFindingSink struct{}

func (collectingFindingSink) WriteFinding(scanner.Finding) error { return nil }
func (collectingFindingSink) Close() error                       { return nil }

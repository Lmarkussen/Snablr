package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"snablr/internal/config"
	"snablr/internal/metrics"
	"snablr/internal/rules"
	"snablr/internal/scanner"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// manyFilesClient serves one share of identical credential files, more than
// the job queue holds.
type manyFilesClient struct{ trailingStatusClient }

func (c *manyFilesClient) WalkShareWithOptions(_ string, _ smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("settings%03d.txt", i)
		if err := fn(smb.RemoteFile{Host: "fileserver.example.test", Share: "share", Path: name, Name: name, Size: 40, ModifiedAt: time.Unix(1000, 0).UTC()}); err != nil {
			return err
		}
	}
	return nil
}

func (c *manyFilesClient) ReadFile(string, string) ([]byte, error) {
	return []byte("AdminPassword=Synthetic-Txt-123!\n"), nil
}

func (c *manyFilesClient) ReadFilePrefix(share, path string, _ int64) ([]byte, error) {
	return c.ReadFile(share, path)
}

type failingFindingSink struct{ err error }

func (s failingFindingSink) WriteFinding(scanner.Finding) error { return s.err }
func (s failingFindingSink) Close() error                       { return nil }

// A sink error stops the worker pool; the share walk must stop queueing
// jobs and scanHost must return the error instead of hanging.
func TestScanHostReturnsSinkError(t *testing.T) {
	oldClient := newScanClientFunc
	defer func() { newScanClientFunc = oldClient }()
	newScanClientFunc = func() scanClient { return &manyFilesClient{} }

	cfg := config.Default()
	cfg.Scan.Username = "user"
	cfg.Scan.Password = "password"
	cfg.Scan.WorkerCount = 1
	manager, _, err := rules.LoadManager([]string{filepath.Join("..", "..", "configs", "rules", "default")}, false, rules.ManagerOptions{})
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	sinkErr := errors.New("disk full")
	sink := failingFindingSink{err: sinkErr}
	recorder := metrics.NewCollector()
	engine := scanner.NewEngine(scanner.Options{Recorder: recorder, MaxFileSizeBytes: cfg.Scan.MaxFileSize, MaxReadBytes: scanReadLimit(cfg)}, manager, sink, logx.New("error"))

	done := make(chan error, 1)
	go func() {
		done <- scanHost(context.Background(), "fileserver.example.test", "test", nil, nil, nil, "ctx", "semantics", false, recorder, cfg, engine, sink, nil, logx.New("error"))
	}()
	select {
	case err := <-done:
		if !errors.Is(err, sinkErr) {
			t.Fatalf("scanHost = %v, want the sink error", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("scanHost did not return after the sink failed")
	}
}

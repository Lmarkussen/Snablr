package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"snablr/internal/rules"
	"snablr/pkg/logx"
)

type failingSink struct{ err error }

func (s failingSink) WriteFinding(Finding) error { return s.err }
func (s failingSink) Close() error               { return nil }

// A sink error stops the worker pool; Run must return it instead of
// blocking on a queue nobody reads any more.
func TestRunReturnsSinkErrorWithFullQueue(t *testing.T) {
	// One filename rule and no skip rules, so every file yields a finding
	// wherever the test runs (the default rules skip temp directories).
	rulesDir := t.TempDir()
	rule := "version: 1\nname: sink-error\nrules:\n  - id: filename.sink_error_test\n    name: Sink Error Test\n    type: filename\n    pattern: '(?i)vault'\n    severity: high\n    category: credentials\n    enabled: true\n    action: report\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "rules.yml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, issues, err := rules.LoadManager([]string{rulesDir}, true, rules.ManagerOptions{})
	if err != nil || len(issues) > 0 {
		t.Fatalf("load rules: %v %v", err, issues)
	}
	dir := t.TempDir()
	for i := 0; i < 200; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("vault%03d.txt", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sinkErr := errors.New("disk full")
	engine := NewEngine(Options{Workers: 1}, manager, failingSink{err: sinkErr}, logx.New("error"))
	done := make(chan error, 1)
	go func() { done <- engine.Run(context.Background(), []string{dir}) }()
	select {
	case err := <-done:
		if !errors.Is(err, sinkErr) {
			t.Fatalf("Run = %v, want the sink error", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after the sink failed")
	}
}

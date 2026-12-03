package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"snablr/pkg/logx"
)

type failingSink struct{ err error }

func (s failingSink) WriteFinding(Finding) error { return s.err }
func (s failingSink) Close() error               { return nil }

// A sink error stops the worker pool; Run must return it instead of
// blocking on a queue nobody reads any more.
func TestRunReturnsSinkErrorWithFullQueue(t *testing.T) {
	// Not under the system temp directory: a skip rule matches /tmp paths.
	dir, err := os.MkdirTemp(".", "sinkerr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("vault%03d.kdbx", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sinkErr := errors.New("disk full")
	engine := NewEngine(Options{Workers: 1}, loadOfficeRules(t), failingSink{err: sinkErr}, logx.New("error"))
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

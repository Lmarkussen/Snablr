package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"snablr/internal/config"
	"snablr/internal/discovery"
	"snablr/internal/metrics"
	"snablr/internal/scanner"
	"snablr/internal/smb"
	"snablr/pkg/logx"
)

// connectTimeoutError is what a TCP connect to a host that drops port 445
// returns: net reports dial timeouts as matching context.DeadlineExceeded.
func connectTimeoutError(t *testing.T) error {
	t.Helper()
	err := &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("test error must match context.DeadlineExceeded like a real dial timeout")
	}
	return err
}

type timeoutErr struct{}

func (timeoutErr) Error() string        { return "i/o timeout" }
func (timeoutErr) Timeout() bool        { return true }
func (timeoutErr) Is(target error) bool { return target == context.DeadlineExceeded }

type unreachableHostClient struct {
	host    string
	dialErr error
	mu      *sync.Mutex
	walked  *[]string
}

func (*unreachableHostClient) SetMaxReadSize(int64)                               {}
func (*unreachableHostClient) SetOperationContext(context.Context, time.Duration) {}
func (*unreachableHostClient) Close() error                                       { return nil }
func (c *unreachableHostClient) ConnectWithAuth(host string, _ smb.Auth) error {
	c.host = host
	if strings.HasPrefix(host, "down") {
		return fmt.Errorf("SMB connection timed out: %w", c.dialErr)
	}
	return nil
}
func (*unreachableHostClient) ListShares() ([]smb.ShareInfo, error) {
	return []smb.ShareInfo{{Name: "share"}}, nil
}
func (c *unreachableHostClient) WalkShareWithOptions(string, smb.WalkOptions, func(smb.RemoteFile) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	*c.walked = append(*c.walked, c.host)
	return nil
}
func (*unreachableHostClient) ReadFilePrefix(string, string, int64) ([]byte, error) { return nil, nil }
func (*unreachableHostClient) ReadFile(string, string) ([]byte, error)              { return nil, nil }

// Stealth mode skips the TCP 445 sweep, so unreachable hosts reach the scan
// loop. Their connect timeout must not be taken for the scan time limit: the
// scan used to stop there, report "time limit reached" and skip every later
// host.
func TestRunScanContinuesAfterHostConnectTimeout(t *testing.T) {
	origPreflight, origWriter, origResolve, origClient := runScanPreflightFunc, newOutputWriterFunc, resolveTargetsFunc, newScanClientFunc
	defer func() {
		runScanPreflightFunc, newOutputWriterFunc, resolveTargetsFunc, newScanClientFunc = origPreflight, origWriter, origResolve, origClient
	}()
	dialErr := connectTimeoutError(t)
	var mu sync.Mutex
	var walked []string
	runScanPreflightFunc = func(context.Context, config.Config, bool, *logx.Logger) error { return nil }
	resolveTargetsFunc = func(context.Context, config.ScanConfig, discovery.Logger, metrics.Recorder) (discovery.PipelineResult, error) {
		var targets []discovery.Target
		for _, host := range []string{"up1.example.test", "down.example.test", "up2.example.test"} {
			targets = append(targets, discovery.Target{Input: host, Hostname: host, Reachable445: true, Source: "test"})
		}
		return discovery.PipelineResult{AllTargets: targets, ReachableTargets: targets}, nil
	}
	newOutputWriterFunc = func(config.OutputConfig) (scanner.FindingSink, error) { return noopSink{}, nil }
	newScanClientFunc = func() scanClient { return &unreachableHostClient{dialErr: dialErr, mu: &mu, walked: &walked} }

	out := t.TempDir()
	err := RunScan(context.Background(), ScanOptions{
		Username:          "user",
		Password:          "pass",
		Targets:           []string{"up1.example.test", "down.example.test", "up2.example.test"},
		NoTUI:             true,
		SQLiteStateFile:   filepath.Join(out, "timeout.db"),
		ScannedTargetsOut: filepath.Join(out, "scanned_targets.txt"),
	})
	if err == nil || !strings.Contains(err.Error(), "down.example.test") {
		t.Fatalf("the unreachable host must be reported as a failed host, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(walked) != 2 {
		t.Fatalf("both reachable hosts must be scanned, walked %v", walked)
	}
}

// slowHostClient walks until the scan's context ends.
type slowHostClient struct {
	ctx    context.Context
	mu     *sync.Mutex
	walked *int
}

func (*slowHostClient) SetMaxReadSize(int64) {}
func (c *slowHostClient) SetOperationContext(ctx context.Context, _ time.Duration) {
	c.ctx = ctx
}
func (*slowHostClient) Close() error                           { return nil }
func (*slowHostClient) ConnectWithAuth(string, smb.Auth) error { return nil }
func (*slowHostClient) ListShares() ([]smb.ShareInfo, error) {
	return []smb.ShareInfo{{Name: "share"}}, nil
}
func (c *slowHostClient) WalkShareWithOptions(string, smb.WalkOptions, func(smb.RemoteFile) error) error {
	c.mu.Lock()
	*c.walked++
	c.mu.Unlock()
	<-c.ctx.Done()
	return c.ctx.Err()
}
func (*slowHostClient) ReadFilePrefix(string, string, int64) ([]byte, error) { return nil, nil }
func (*slowHostClient) ReadFile(string, string) ([]byte, error)              { return nil, nil }

// The real time limit still stops the scan gracefully.
func TestRunScanStopsAtMaxScanTime(t *testing.T) {
	origPreflight, origWriter, origResolve, origClient := runScanPreflightFunc, newOutputWriterFunc, resolveTargetsFunc, newScanClientFunc
	defer func() {
		runScanPreflightFunc, newOutputWriterFunc, resolveTargetsFunc, newScanClientFunc = origPreflight, origWriter, origResolve, origClient
	}()
	var mu sync.Mutex
	walked := 0
	runScanPreflightFunc = func(context.Context, config.Config, bool, *logx.Logger) error { return nil }
	resolveTargetsFunc = func(context.Context, config.ScanConfig, discovery.Logger, metrics.Recorder) (discovery.PipelineResult, error) {
		var targets []discovery.Target
		for _, host := range []string{"slow1.example.test", "slow2.example.test"} {
			targets = append(targets, discovery.Target{Input: host, Hostname: host, Reachable445: true, Source: "test"})
		}
		return discovery.PipelineResult{AllTargets: targets, ReachableTargets: targets}, nil
	}
	newOutputWriterFunc = func(config.OutputConfig) (scanner.FindingSink, error) { return noopSink{}, nil }
	newScanClientFunc = func() scanClient { return &slowHostClient{mu: &mu, walked: &walked} }

	out := t.TempDir()
	err := RunScan(context.Background(), ScanOptions{
		Username:          "user",
		Password:          "pass",
		Targets:           []string{"slow1.example.test", "slow2.example.test"},
		NoTUI:             true,
		MaxScanTime:       "300ms",
		SQLiteStateFile:   filepath.Join(out, "limit.db"),
		ScannedTargetsOut: filepath.Join(out, "scanned_targets.txt"),
	})
	if err != nil {
		t.Fatalf("the time limit must end the scan gracefully, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if walked != 1 {
		t.Fatalf("the scan must stop at the time limit, walked %d hosts", walked)
	}
}

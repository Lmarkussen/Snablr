package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snablr/internal/credentialanalysis"
	"snablr/internal/rules"
	"snablr/internal/wiminspect"
	"snablr/pkg/logx"
)

const testMiB = 1024 * 1024

func deploymentImageEngine(enabled bool) *Engine {
	return NewEngine(Options{
		WIM: wiminspect.Options{
			Enabled:                enabled,
			AutoWIMMaxSize:         128 * testMiB,
			MaxWIMSize:             128 * testMiB,
			DeploymentImages:       true,
			MaxDeploymentReadBytes: 64 * testMiB,
		},
	}, &rules.Manager{}, nil, logx.New("error"))
}

func findingForRule(findings []Finding, ruleID string) (Finding, bool) {
	for _, finding := range findings {
		for _, id := range append([]string{finding.RuleID}, finding.MatchedRuleIDs...) {
			if id == ruleID {
				return finding, true
			}
		}
	}
	return Finding{}, false
}

func TestOversizedDeploymentImageIsReportedForReview(t *testing.T) {
	engine := deploymentImageEngine(true)
	meta := FileMetadata{Host: "wds01", Share: "REMINST", FilePath: "Images/Win11/install.wim", Name: "install.wim", Extension: ".wim", Size: 4096 * testMiB}
	if engine.NeedsContent(meta) {
		t.Fatal("an oversized install image must not be read whole")
	}
	// Without a way to read it in place (no random access), the image is
	// listed for review.
	evaluation := engine.EvaluateContext(context.Background(), meta, nil)
	if !evaluation.Skipped {
		t.Fatal("oversized image should be skipped")
	}
	finding, ok := findingForRule(evaluation.Findings, DeploymentImageRuleID)
	if !ok {
		t.Fatalf("deployment image finding missing: %#v", evaluation.Findings)
	}
	if finding.Actionable || finding.TriageClass != triageWeakReview {
		t.Fatalf("deployment image finding must be review, got actionable=%v triage=%q", finding.Actionable, finding.TriageClass)
	}
	if !strings.Contains(finding.Context, "automatic inspection limit") {
		t.Fatalf("finding should say why the image was not opened: %q", finding.Context)
	}
}

func TestOversizedInstallationMediaStaysSilent(t *testing.T) {
	engine := deploymentImageEngine(true)
	for _, meta := range []FileMetadata{
		{Share: "Software", FilePath: "ISO/W11/sources/install.wim", Name: "install.wim", Extension: ".wim", Size: 4096 * testMiB},
		{Share: "Software", FilePath: "ISO/W11/sources/boot.wim", Name: "boot.wim", Extension: ".wim", Size: 600 * testMiB},
	} {
		if engine.NeedsContent(meta) || engine.NeedsRandomAccess(meta) {
			t.Fatalf("%s must keep the automatic WIM limit", meta.FilePath)
		}
		if evaluation := engine.EvaluateContext(context.Background(), meta, nil); len(evaluation.Findings) != 0 {
			t.Fatalf("%s: unexpected findings %#v", meta.FilePath, evaluation.Findings)
		}
	}
}

func TestDeploymentImagesAreReadInPlace(t *testing.T) {
	enabled := deploymentImageEngine(true)
	stealthLike := deploymentImageEngine(false)
	for _, meta := range []FileMetadata{
		{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB},
		{Share: "REMINST", FilePath: "Images/Win11/install.wim", Name: "install.wim", Extension: ".wim", Size: 6000 * testMiB},
	} {
		if enabled.NeedsContent(meta) || !enabled.NeedsRandomAccess(meta) {
			t.Fatalf("%s: oversized deployment image must be read in place, not whole", meta.FilePath)
		}
		if !stealthLike.NeedsRandomAccess(meta) {
			t.Fatalf("%s: with WIM inspection off the deployment image is still read in place", meta.FilePath)
		}
	}
	small := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 50 * testMiB}
	if !enabled.NeedsContent(small) || enabled.NeedsRandomAccess(small) {
		t.Fatal("a deployment image within the WIM limit keeps the whole-file path")
	}
	off := NewEngine(Options{WIM: wiminspect.Options{Enabled: true, AutoWIMMaxSize: 128 * testMiB, MaxWIMSize: 128 * testMiB}}, &rules.Manager{}, nil, logx.New("error"))
	if off.NeedsRandomAccess(FileMetadata{Share: "REMINST", FilePath: "Boot/x64/Images/boot.wim", Name: "boot.wim", Extension: ".wim", Size: 600 * testMiB}) {
		t.Fatal("in-place reading must follow wim.deployment_images")
	}
}

type memoryRandomAccess struct {
	*bytes.Reader
	closed bool
}

func (m *memoryRandomAccess) Err() error   { return nil }
func (m *memoryRandomAccess) Close() error { m.closed = true; return nil }

func wimFixture(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "wimfile", "testdata", name+".wim.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEvaluateRandomAccessHarvestsBootstrap(t *testing.T) {
	data := wimFixture(t, "lzx")
	collector := &recordingCandidateSink{}
	engine := deploymentImageEngine(true)
	engine.SetCredentialCandidateSink(collector)
	meta := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB}
	evaluation := engine.EvaluateRandomAccess(context.Background(), meta, &memoryRandomAccess{Reader: bytes.NewReader(data)})
	if evaluation.Cleanup != nil {
		defer func() { _ = evaluation.Cleanup() }()
	}
	for _, binary := range evaluation.BinaryArtifacts {
		defer binary.Close()
	}
	if evaluation.Skipped {
		t.Fatalf("in-place read skipped: %s", evaluation.SkipReason)
	}
	if !hasCandidateValue(collector.candidates, "Fixture-Bootstrap-01!", "svc_fixture", "CORP", credentialanalysis.Confirmed) {
		t.Fatalf("Bootstrap.ini credential missing: %#v", collector.candidates)
	}
	if _, ok := findingForRule(evaluation.Findings, DeploymentImageRuleID); ok {
		t.Fatal("a deployment image that was read must not be reported as not inspected")
	}
	var actionable bool
	for _, finding := range evaluation.Findings {
		if strings.Contains(finding.FilePath, "Bootstrap.ini") && finding.Actionable {
			actionable = true
		}
	}
	if !actionable {
		t.Fatalf("no actionable Bootstrap.ini finding: %#v", evaluation.Findings)
	}
}

func TestEvaluateRandomAccessOverBudgetIsReported(t *testing.T) {
	data := wimFixture(t, "none")
	engine := NewEngine(Options{WIM: wiminspect.Options{Enabled: false, AutoWIMMaxSize: 128 * testMiB, MaxWIMSize: 128 * testMiB, DeploymentImages: true, MaxDeploymentReadBytes: 4096}}, &rules.Manager{}, nil, logx.New("error"))
	meta := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB}
	evaluation := engine.EvaluateRandomAccess(context.Background(), meta, &memoryRandomAccess{Reader: bytes.NewReader(data)})
	finding, ok := findingForRule(evaluation.Findings, DeploymentImageRuleID)
	if !ok || !strings.Contains(finding.Context, "budget") {
		t.Fatalf("over-budget image must be reported for review: %#v", evaluation.Findings)
	}
}

func TestWorkerPoolReadsDeploymentImageInPlace(t *testing.T) {
	data := wimFixture(t, "lzx")
	engine := deploymentImageEngine(true)
	file := &memoryRandomAccess{Reader: bytes.NewReader(data)}
	loads := 0
	jobs := make(chan Job, 1)
	jobs <- Job{
		Metadata: FileMetadata{Host: "synthetic-host", Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB},
		LoadContent: func(context.Context, FileMetadata) ([]byte, error) {
			loads++
			return nil, nil
		},
		OpenRandomAccess: func(context.Context, FileMetadata) (RandomAccessFile, error) { return file, nil },
	}
	close(jobs)
	sink := &orderingSink{}
	if err := NewWorkerPool(engine, sink, logx.New("error"), nil, 1).Scan(context.Background(), jobs); err != nil {
		t.Fatal(err)
	}
	if loads != 0 || !file.closed {
		t.Fatalf("image must be read in place and closed: loads=%d closed=%v", loads, file.closed)
	}
	found := false
	for _, event := range sink.events {
		if strings.Contains(event, "Bootstrap.ini") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no Bootstrap.ini finding reached the sink: %v", sink.events)
	}
}

func TestBootImageWithoutRandomAccessIsReported(t *testing.T) {
	engine := deploymentImageEngine(false)
	meta := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB}
	if engine.NeedsContent(meta) {
		t.Fatal("disabled WIM inspection must not read the image whole")
	}
	finding, ok := findingForRule(engine.EvaluateContext(context.Background(), meta, nil).Findings, DeploymentImageRuleID)
	if !ok || !strings.Contains(finding.Context, "deployment boot image not opened: wim inspection disabled") {
		t.Fatalf("boot image finding missing or wrong: %#v", finding)
	}
}

func TestFailedDeploymentImageInspectionIsReported(t *testing.T) {
	engine := deploymentImageEngine(true)
	garbage := []byte("not a wim image")
	boot := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: int64(len(garbage))}
	if _, ok := findingForRule(engine.EvaluateContext(context.Background(), boot, garbage).Findings, DeploymentImageRuleID); !ok {
		t.Fatal("a deployment image that could not be opened must be reported")
	}
	other := FileMetadata{Share: "Software", FilePath: "images/tools.wim", Name: "tools.wim", Extension: ".wim", Size: int64(len(garbage))}
	if evaluation := engine.EvaluateContext(context.Background(), other, garbage); len(evaluation.Findings) != 0 {
		t.Fatalf("an ordinary WIM that fails keeps reporting nothing: %#v", evaluation.Findings)
	}
}

package scanner

import (
	"context"
	"os"
	"os/exec"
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
			Enabled:          enabled,
			AutoWIMMaxSize:   128 * testMiB,
			MaxWIMSize:       128 * testMiB,
			MaxBootImageSize: 1024 * testMiB,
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
		t.Fatal("an oversized install image must not be read")
	}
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
		if engine.NeedsContent(meta) {
			t.Fatalf("%s must keep the automatic WIM limit", meta.FilePath)
		}
		if evaluation := engine.EvaluateContext(context.Background(), meta, nil); len(evaluation.Findings) != 0 {
			t.Fatalf("%s: unexpected findings %#v", meta.FilePath, evaluation.Findings)
		}
	}
}

func TestBootImageIsReadAboveAutomaticLimit(t *testing.T) {
	engine := deploymentImageEngine(true)
	meta := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB}
	if !engine.NeedsContent(meta) {
		t.Fatal("a boot image within the boot image limit must be read")
	}
}

func TestBootImageWithWIMInspectionDisabledIsReported(t *testing.T) {
	engine := deploymentImageEngine(false)
	meta := FileMetadata{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * testMiB}
	if engine.NeedsContent(meta) {
		t.Fatal("disabled WIM inspection must not read the image")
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

func TestEngineHarvestsBootstrapFromBootImageAboveAutomaticLimit(t *testing.T) {
	wimlib, err := exec.LookPath("wimlib-imagex")
	if err != nil {
		t.Skip("wimlib-imagex not available")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.MkdirAll(filepath.Join(source, "Deploy", "Control"), 0o755); err != nil {
		t.Fatal(err)
	}
	bootstrap := "[Settings]\r\nPriority=Default\r\n\r\n[Default]\r\nDeployRoot=\\\\deploy01.corp.example\\DeploymentShare$\r\nUserDomain=CORP\r\nUserID=svc_deployment\r\nUserPassword=Synthetic-Boot-Image-77!\r\nSkipBDDWelcome=YES\r\n"
	if err := os.WriteFile(filepath.Join(source, "Deploy", "Control", "Bootstrap.ini"), []byte(bootstrap), 0o600); err != nil {
		t.Fatal(err)
	}
	wimPath := filepath.Join(root, "LiteTouchPE_x64.wim")
	if output, err := exec.Command(wimlib, "capture", source, wimPath, "Lite Touch Windows PE (x64)", "--compress=none").CombinedOutput(); err != nil {
		t.Fatalf("create WIM: %v\n%s", err, output)
	}
	content, err := os.ReadFile(wimPath)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(content))
	limits := wiminspect.Options{Enabled: true, AutoWIMMaxSize: size - 1, MaxWIMSize: size - 1, MaxBootImageSize: size}

	collector := &recordingCandidateSink{}
	engine := NewEngine(Options{WIM: limits}, &rules.Manager{}, nil, logx.New("error"))
	engine.SetCredentialCandidateSink(collector)
	evaluation := engine.EvaluateContext(context.Background(), FileMetadata{
		Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: size,
	}, content)
	if evaluation.Cleanup != nil {
		defer func() { _ = evaluation.Cleanup() }()
	}
	if evaluation.Skipped {
		t.Fatalf("boot image unexpectedly skipped: %s", evaluation.SkipReason)
	}
	if !hasCandidateValue(collector.candidates, "Synthetic-Boot-Image-77!", "svc_deployment", "CORP", credentialanalysis.Confirmed) {
		t.Fatalf("Bootstrap.ini credential missing: %#v", collector.candidates)
	}

	// The same image under an ordinary name keeps the automatic limit.
	plain := NewEngine(Options{WIM: limits}, &rules.Manager{}, nil, logx.New("error"))
	if plain.NeedsContent(FileMetadata{Share: "Software", FilePath: "images/tools.wim", Name: "tools.wim", Extension: ".wim", Size: size}) {
		t.Fatal("ordinary WIM above the automatic limit must not be read")
	}
}

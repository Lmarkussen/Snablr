package scanner

import (
	"strings"
	"testing"
)

func TestCredentialFreeShareFindingIsActionable(t *testing.T) {
	base := FileMetadata{Host: "files01", Share: "Public", ShareType: "disk", Source: "targets"}
	f := CredentialFreeShareFinding(base, "null session", "null", "listed by the host")
	if f.RuleID != CredentialFreeShareRuleID {
		t.Fatalf("rule = %q", f.RuleID)
	}
	if !f.Actionable || f.TriageClass != triageActionable {
		t.Fatalf("finding is not actionable: class=%q", f.TriageClass)
	}
	if f.Severity != "high" {
		t.Fatalf("severity = %q, want high", f.Severity)
	}
	if f.Host != "files01" || f.Share != "Public" || f.FilePath != ShareRootPath {
		t.Fatalf("location = %s/%s/%q", f.Host, f.Share, f.FilePath)
	}
	if !strings.Contains(f.Context, `\\files01\Public was read through a null session`) || !strings.Contains(f.Context, "listed by the host") {
		t.Fatalf("context = %q", f.Context)
	}
	t.Logf("score=%d confidence=%s", f.ConfidenceScore, f.Confidence)
}

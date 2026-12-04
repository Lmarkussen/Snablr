package scanner

import (
	"strings"
	"testing"

	"snablr/internal/sharepoint"
)

func TestSharePointExposureFindings(t *testing.T) {
	base := FileMetadata{Host: "http://intranet", Share: "/sites/hr", Source: "sharepoint"}
	anon := SharePointExposureFinding(base, sharepoint.Exposure{Kind: sharepoint.ExposureAnonymous})
	if anon.RuleID != SharePointAnonymousRuleID || !anon.Actionable || anon.Severity != "high" || anon.FilePath != ShareRootPath {
		t.Fatalf("anonymous finding = %s actionable=%v severity=%s path=%q", anon.RuleID, anon.Actionable, anon.Severity, anon.FilePath)
	}
	if !strings.Contains(anon.Context, "http://intranet/sites/hr/ answered without credentials") {
		t.Fatalf("anonymous context = %q", anon.Context)
	}
	grant := SharePointExposureFinding(base, sharepoint.Exposure{Kind: sharepoint.ExposureBroadGrant, Path: "Shared Documents", Principal: "All Users (windows)", Roles: []string{"Read"}})
	if grant.RuleID != SharePointBroadGrantRuleID || grant.Actionable || grant.TriageClass == triageActionable || grant.FilePath != "Shared Documents" {
		t.Fatalf("grant finding = %s class=%s path=%q", grant.RuleID, grant.TriageClass, grant.FilePath)
	}
	if grant.Context != "http://intranet/sites/hr/Shared Documents grants Read to All Users (windows)" {
		t.Fatalf("grant context = %q", grant.Context)
	}
}

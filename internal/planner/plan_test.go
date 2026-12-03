package planner

import (
	"strings"
	"testing"
)

func TestPlanSharesPrioritizesADShares(t *testing.T) {
	t.Parallel()

	planned := PlanShares([]ShareInput{
		{Host: "dc01", Share: "Public", PrioritizeADShares: true},
		{Host: "dc01", Share: "NETLOGON", PrioritizeADShares: true},
		{Host: "dc01", Share: "SYSVOL", PrioritizeADShares: true},
	}, FilterOptions{})

	if len(planned) != 3 {
		t.Fatalf("expected 3 planned shares, got %d", len(planned))
	}
	if planned[0].Share != "SYSVOL" || planned[1].Share != "NETLOGON" {
		t.Fatalf("unexpected share order: %#v", planned)
	}
	if !strings.Contains(planned[0].Reason, "SYSVOL") {
		t.Fatalf("expected SYSVOL reason, got %q", planned[0].Reason)
	}
}

func TestPlanFilesBoostsPoliciesAndExtensions(t *testing.T) {
	t.Parallel()

	planned := PlanFiles([]FileInput{
		{
			Host:               "dc01",
			Share:              "SYSVOL",
			Path:               "Policies/Groups.xml",
			Extension:          ".xml",
			Source:             "ldap",
			PrioritizeADShares: true,
		},
		{
			Host:               "dc01",
			Share:              "Public",
			Path:               "notes/readme.txt",
			Extension:          ".txt",
			Source:             "ldap",
			PrioritizeADShares: true,
		},
	}, FilterOptions{})

	if len(planned) != 2 {
		t.Fatalf("expected 2 planned files, got %d", len(planned))
	}
	if planned[0].Path != "Policies/Groups.xml" {
		t.Fatalf("unexpected file order: %#v", planned)
	}
	if !strings.Contains(planned[0].Reason, "Policies") {
		t.Fatalf("expected Policies reason, got %q", planned[0].Reason)
	}
}

func TestPlanFiltersLimitSharesAndPaths(t *testing.T) {
	t.Parallel()

	sharePlan := PlanShares([]ShareInput{
		{Host: "fileserver01", Share: "Finance"},
		{Host: "fileserver01", Share: "Backups"},
	}, FilterOptions{
		IncludeShares: []string{"Finance"},
		ExcludeShares: []string{"Backups"},
	})
	if len(sharePlan) != 1 || sharePlan[0].Share != "Finance" {
		t.Fatalf("unexpected filtered share plan: %#v", sharePlan)
	}

	filePlan := PlanFiles([]FileInput{
		{Host: "dc01", Share: "SYSVOL", Path: "Policies/Groups.xml", Extension: ".xml"},
		{Host: "dc01", Share: "SYSVOL", Path: "Policies/Deep/Nested/file.xml", Extension: ".xml"},
		{Host: "dc01", Share: "SYSVOL", Path: "Scripts/logon.ps1", Extension: ".ps1"},
	}, FilterOptions{
		IncludePaths: []string{"Policies/"},
		ExcludePaths: []string{"Policies/Deep"},
		MaxDepth:     1,
	})
	if len(filePlan) != 1 || filePlan[0].Path != "Policies/Groups.xml" {
		t.Fatalf("unexpected filtered file plan: %#v", filePlan)
	}
}

// SMB paths are case-insensitive; "--path finance" must select "Finance".
func TestPlanPathFiltersAreCaseInsensitive(t *testing.T) {
	t.Parallel()

	filePlan := PlanFiles([]FileInput{
		{Host: "fs01", Share: "Data", Path: "Finance/Exports/q1.xlsx", Extension: ".xlsx"},
		{Host: "fs01", Share: "Data", Path: "Finance/Archive/q0.xlsx", Extension: ".xlsx"},
		{Host: "fs01", Share: "Data", Path: "HR/staff.xlsx", Extension: ".xlsx"},
	}, FilterOptions{
		IncludePaths: []string{"finance"},
		ExcludePaths: []string{"FINANCE/archive"},
	})
	if len(filePlan) != 1 || filePlan[0].Path != "Finance/Exports/q1.xlsx" {
		t.Fatalf("unexpected filtered file plan: %#v", filePlan)
	}
}

func TestPlanPathFiltersUseScopePath(t *testing.T) {
	t.Parallel()

	version := FileInput{Host: "http://sp", Share: "/", Path: "_vti_history/512/Docs/Rutiner/vpn.txt", Extension: ".txt", ScopePath: "Docs/Rutiner/vpn.txt"}
	if planned := PlanFiles([]FileInput{version}, FilterOptions{IncludePaths: []string{"Docs"}, MaxDepth: 2}); len(planned) != 1 {
		t.Fatalf("version of an included file planned %d times, want 1", len(planned))
	}
	if planned := PlanFiles([]FileInput{version}, FilterOptions{ExcludePaths: []string{"Docs/Rutiner"}}); len(planned) != 0 {
		t.Fatalf("version of an excluded file was planned")
	}
}

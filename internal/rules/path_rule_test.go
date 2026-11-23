package rules

import (
	"reflect"
	"testing"
)

func TestFolderSegments(t *testing.T) {
	cases := map[string][]string{
		"a/b/c.txt":             {"a", "b"},
		`a\b\c.txt`:             {"a", "b"},
		"c.txt":                 nil,
		"a/b.zip!x/y/z.txt":     {"a"},
		"./a//b/c.txt":          {"a", "b"},
		"Barnevern/Saker/1.pdf": {"Barnevern", "Saker"},
	}
	for input, want := range cases {
		if got := FolderSegments(input); !reflect.DeepEqual(got, want) {
			t.Errorf("FolderSegments(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestPathRuleMatchesFolderNamesOnly(t *testing.T) {
	files := []RuleFile{{Version: 1, Name: "t", SourceFile: "t.yml", Rules: []Rule{{
		ID: "path.test", Name: "Test", Type: RuleTypePath, Pattern: "^bup$", Severity: SeverityHigh,
		Category: "test", Enabled: true, Action: ActionReport, SourceFile: "t.yml",
	}}}}
	manager, issues := newTestManager(files)
	if len(issues) > 0 {
		t.Fatalf("path rule rejected: %v", issues)
	}
	if got := manager.RulesByType(RuleTypePath); len(got) != 1 {
		t.Fatalf("want one path rule, got %d", len(got))
	}
	if matches := manager.MatchFilename(Candidate{Path: "Helse/BUP/notat.docx", Name: "notat.docx"}); len(matches) != 1 {
		t.Fatalf("folder BUP must match: %+v", matches)
	}
	for _, candidate := range []Candidate{
		{Path: "Helse/bup.docx", Name: "bup.docx"},
		{Path: "Helse/BUP-arkiv/notat.docx", Name: "notat.docx"},
	} {
		if matches := manager.MatchFilename(candidate); len(matches) != 0 {
			t.Fatalf("%s must not match: %+v", candidate.Path, matches)
		}
	}
}

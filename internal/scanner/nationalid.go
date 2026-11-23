package scanner

import (
	"fmt"
	"strings"

	"snablr/internal/nationalid"
	"snablr/internal/rules"
)

// Norwegian national identity numbers (fødselsnummer, D-nummer, H-nummer)
// are validated by their control digits and date, then reported by how much
// context they have:
//
//   - many valid numbers (an export or register) are actionable;
//   - a few numbers next to a label ("Fødselsnummer:", an "fnr" column) are
//     review material;
//   - a lone valid number without a label is not reported: random 11-digit
//     numbers pass the checks about 1 in 3000 times;
//   - synthetic test numbers (month + 80) identify no one and are review;
//   - in a document about a sensitive subject or in a sensitive folder the
//     numbers make a critical case file (see resolveSensitiveFindings).

const NationalIDRuleID = "nationalid.norwegian_identity_numbers"

const (
	tagNationalID     = "pii:national-id"
	tagNationalIDBulk = "pii:national-id-bulk"
	tagSyntheticID    = "pii:synthetic-test-id"
	tagTriageReview   = "triage:review"
)

// nationalIDBulkMinimum is the number of valid numbers that makes a file an
// identity number register.
const nationalIDBulkMinimum = 5

// nationalIDExamples is how many numbers the evidence lists.
const nationalIDExamples = 10

var nationalIDRule = rules.Rule{
	ID:          NationalIDRuleID,
	Name:        "Norwegian National Identity Numbers",
	Description: "Valid Norwegian national identity numbers (fødselsnummer, D-nummer, H-nummer) were found.",
	Type:        rules.RuleTypeContent,
	Severity:    rules.SeverityHigh,
	Confidence:  rules.ConfidenceHigh,
	Category:    "pii",
	Tags:        []string{"pii", "national-id", tagNationalID, "norwegian"},
	Explanation: "National identity numbers identify people and are used to look them up in public and health registers; together with names they are the core of most personal data exports.",
	Remediation: "Remove identity number exports from shared locations or restrict them to the people who need them, and check whether the data should be kept at all.",
}

func nationalIDFindings(meta FileMetadata, content []byte) []Finding {
	if len(content) == 0 {
		return nil
	}
	result := nationalid.Find(string(content))
	if len(result.Matches) == 0 {
		return nil
	}
	var real, synthetic []nationalid.Match
	labelled := 0
	for _, match := range result.Matches {
		if match.Kind == nationalid.Synthetic {
			synthetic = append(synthetic, match)
			continue
		}
		real = append(real, match)
		if match.Labelled {
			labelled++
		}
	}

	rule := nationalIDRule
	var reported []nationalid.Match
	switch {
	// A register: many numbers, and most 11-digit numbers in the file are
	// valid (an account number list has a few valid ones by chance).
	case len(real) >= nationalIDBulkMinimum && (labelled >= nationalIDBulkMinimum || len(real)*2 >= result.Candidates):
		reported = real
		rule.Tags = append(append([]string{}, rule.Tags...), tagNationalIDBulk)
	case labelled > 0:
		reported = real
		rule.Severity = rules.SeverityMedium
		rule.Tags = append(append([]string{}, rule.Tags...), tagTriageReview)
	case len(synthetic) > 0 && (syntheticLabelled(synthetic) || (len(synthetic) >= nationalIDBulkMinimum && len(synthetic)*2 >= result.Candidates)):
		reported = synthetic
		rule.Severity = rules.SeverityLow
		rule.Tags = append(append([]string{}, rule.Tags...), tagSyntheticID, tagTriageReview)
	default:
		return nil
	}

	summary := nationalIDSummary(reported)
	evidence := findingEvidence{
		SignalType:          "validated",
		Match:               reported[0].Raw,
		MatchedText:         reported[0].Raw,
		MatchedTextRedacted: reported[0].Raw,
		Context:             summary,
		ContextRedacted:     summary,
		LineNumber:          reported[0].Line,
	}
	return []Finding{newFinding(rule, meta, evidence)}
}

func syntheticLabelled(matches []nationalid.Match) bool {
	for _, match := range matches {
		if match.Labelled {
			return true
		}
	}
	return false
}

func nationalIDSummary(matches []nationalid.Match) string {
	kinds := map[nationalid.Kind]int{}
	labelled := 0
	for _, match := range matches {
		kinds[match.Kind]++
		if match.Labelled {
			labelled++
		}
	}
	var parts []string
	for _, kind := range []nationalid.Kind{nationalid.Fodselsnummer, nationalid.DNummer, nationalid.HNummer, nationalid.Synthetic} {
		if kinds[kind] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", kinds[kind], kind))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d valid identity number(s): %s; %d next to a label", len(matches), strings.Join(parts, ", "), labelled)
	for index, match := range matches {
		if index >= nationalIDExamples {
			fmt.Fprintf(&b, "\n... %d more", len(matches)-index)
			break
		}
		fmt.Fprintf(&b, "\nline %d: %s (%s)", match.Line, match.Raw, match.Kind)
	}
	return b.String()
}

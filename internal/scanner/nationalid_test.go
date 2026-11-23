package scanner

import (
	"fmt"
	"strings"
	"testing"
)

// testIdentityNumber builds a number with valid control digits from its
// parts so no identity number is written in the source; "" when impossible.
func testIdentityNumber(day, month, year, individual int) string {
	base := fmt.Sprintf("%02d%02d%02d%03d", day, month, year%100, individual)
	w1 := []int{3, 7, 6, 1, 8, 9, 4, 5, 2}
	w2 := []int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2}
	digits := make([]int, 0, 11)
	for _, c := range base {
		digits = append(digits, int(c-'0'))
	}
	sum := 0
	for i, w := range w1 {
		sum += digits[i] * w
	}
	k1 := (11 - sum%11) % 11
	if k1 == 10 {
		return ""
	}
	digits = append(digits, k1)
	sum = 0
	for i, w := range w2 {
		sum += digits[i] * w
	}
	k2 := (11 - sum%11) % 11
	if k2 == 10 {
		return ""
	}
	return fmt.Sprintf("%s%d%d", base, k1, k2)
}

func testIdentityNumbers(n, monthOffset int) []string {
	var out []string
	for individual := 600; len(out) < n; individual++ {
		if number := testIdentityNumber(1+individual%28, 1+individual%12+monthOffset, 60+individual%40, individual); number != "" {
			out = append(out, number)
		}
	}
	return out
}

func nationalIDOnly(findings []Finding) []Finding {
	var out []Finding
	for _, finding := range findings {
		for _, id := range finding.MatchedRuleIDs {
			if id == NationalIDRuleID {
				out = append(out, finding)
				break
			}
		}
	}
	return out
}

func TestNationalIDRegisterIsActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	var b strings.Builder
	b.WriteString("Navn;Fødselsnummer;Avdeling\n")
	for i, number := range testIdentityNumbers(12, 0) {
		fmt.Fprintf(&b, "Syntetisk %d;%s;Lønn\n", i, number)
	}
	findings := nationalIDOnly(evaluateSensitive(t, engine, "Lønn/ansatte-2025.csv", b.String()))
	if len(findings) != 1 || !findings[0].Actionable || findings[0].Severity != "high" || findings[0].Category != "pii" {
		t.Fatalf("a register of identity numbers must be actionable: %+v", findings)
	}
	if !strings.HasPrefix(findings[0].Context, "12 valid identity number(s): 12 fødselsnummer; 12 next to a label") {
		t.Fatalf("unexpected evidence: %q", findings[0].Context)
	}
}

func TestNationalIDLabelledSingleIsReview(t *testing.T) {
	engine := newNoiseEngine(t)
	number := testIdentityNumbers(1, 0)[0]
	findings := nationalIDOnly(evaluateSensitive(t, engine, "HR/kontrakt.txt", "Arbeidsavtale\nFødselsnummer: "+number+"\n"))
	if len(findings) != 1 || findings[0].Actionable || findings[0].Severity != "medium" {
		t.Fatalf("one labelled number must be review: %+v", findings)
	}
}

func TestNationalIDUnlabelledAndRandomNumbersIgnored(t *testing.T) {
	engine := newNoiseEngine(t)
	number := testIdentityNumbers(1, 0)[0]
	if findings := nationalIDOnly(evaluateSensitive(t, engine, "Logg/app.txt", "request id "+number+" ok\n")); len(findings) != 0 {
		t.Fatalf("a lone unlabelled number must not be reported: %+v", findings)
	}
	// An account or order number list: thousands of 11-digit numbers, a few
	// valid by chance, is not a register.
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&b, "%011d;100,00\n", (int64(i)*7919+12345)*104729%100000000000)
	}
	if findings := nationalIDOnly(evaluateSensitive(t, engine, "Økonomi/kontoer.csv", b.String())); len(findings) != 0 {
		t.Fatalf("random 11-digit numbers must not be a register: %+v", findings)
	}
}

func TestNationalIDSyntheticNumbersAreReview(t *testing.T) {
	engine := newNoiseEngine(t)
	var b strings.Builder
	b.WriteString("fnr;navn\n")
	for _, number := range testIdentityNumbers(8, 80) {
		fmt.Fprintf(&b, "%s;Test Person\n", number)
	}
	findings := nationalIDOnly(evaluateSensitive(t, engine, "Test/testdata.csv", b.String()))
	if len(findings) != 1 || findings[0].Actionable || !findingHasTag(findings[0], tagSyntheticID) {
		t.Fatalf("synthetic test numbers must be review: %+v", findings)
	}
}

func TestNationalIDInSensitiveContextIsCaseFile(t *testing.T) {
	engine := newNoiseEngine(t)
	number := testIdentityNumbers(1, 0)[0]
	// The number is written without a label: the folder gives the context.
	findings := nationalIDOnly(evaluateSensitive(t, engine, "Barnevern/notat.txt", "Samtale med mor.\n"+number+"\n"))
	if len(findings) != 0 {
		t.Fatalf("an unlabelled single number is not reported even in a folder: %+v", findings)
	}
	findings = nationalIDOnly(evaluateSensitive(t, engine, "Felles/brev.txt", "Melding til barnevernet\nFnr: "+number+"\n"))
	if len(findings) != 1 || !findings[0].Actionable || findings[0].Severity != "critical" || !findingHasTag(findings[0], tagSensitiveCaseFile) {
		t.Fatalf("an identity number in a child welfare document is a case file: %+v", findings)
	}
}

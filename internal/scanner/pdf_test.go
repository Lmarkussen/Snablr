package scanner

import (
	"strings"
	"testing"

	"snablr/internal/pdffixture"
)

func pdfLines(lines ...string) []byte {
	var b strings.Builder
	b.WriteString("BT /F1 11 Tf 72 760 Td ")
	for i, line := range lines {
		if i > 0 {
			b.WriteString("0 -14 Td ")
		}
		escaped := strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`, "ø", `\370`, "å", `\345`, "æ", `\346`, "Ø", `\330`).Replace(line)
		b.WriteString("(" + escaped + ") Tj ")
	}
	b.WriteString("ET")
	return pdffixture.Simple(b.String(), pdffixture.Options{Compress: true})
}

func TestPDFCaseFileIsReported(t *testing.T) {
	engine := newNoiseEngine(t)
	document := pdfLines("Bekymringsmelding til barneverntjenesten", "Barnets navn: Syntetisk Testbarn", "Fødselsnummer: SYNTETISK-05")
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Felles/Skannet/dokument-0042.pdf", string(document)))
	caseFiles := 0
	for _, finding := range findings {
		if findingHasTag(finding, tagSensitiveCaseFile) && finding.Actionable {
			caseFiles++
		}
	}
	if caseFiles != 1 {
		t.Fatalf("a child welfare case PDF must be a case file: %+v", findings)
	}
}

func TestPDFPasswordIsHarvested(t *testing.T) {
	manager := newNoiseEngine(t).manager
	document := pdfLines("Tilgang til fagsystemet", "Brukernavn: ola.nordmann", "Passord: Vinter2025!")
	findings, candidates := evaluateNoiseCandidates(t, manager, "brev.pdf", string(document))
	rules := findingRuleSet(findings)
	if !rules["content.note_style_credential_pair_indicators"] && !rules["content.password_assignment_indicators"] {
		t.Fatalf("password in a PDF must be reported: %v", rules)
	}
	found := false
	for _, candidate := range candidates {
		if candidate.Identity == "ola.nordmann" && candidate.Value == "Vinter2025!" {
			found = true
		}
	}
	if !found {
		t.Fatalf("credential in a PDF must be harvested: %+v", candidates)
	}
}

func TestPDFIdentityNumberRegister(t *testing.T) {
	engine := newNoiseEngine(t)
	lines := []string{"Navn;Fødselsnummer"}
	for _, number := range testIdentityNumbers(6, 0) {
		lines = append(lines, "Syntetisk;"+number)
	}
	findings := nationalIDOnly(evaluateSensitive(t, engine, "Lønn/liste.pdf", string(pdfLines(lines...))))
	if len(findings) != 1 || !findings[0].Actionable {
		t.Fatalf("an identity number list in a PDF must be reported: %+v", findings)
	}
}

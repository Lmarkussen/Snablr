package scanner

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"snablr/internal/officefixture"
)

// Synthetic fixtures only: invented names, folders and identifiers.

func evaluateSensitive(t *testing.T, engine *Engine, filePath, content string) []Finding {
	t.Helper()
	name := filepath.Base(filePath)
	meta := FileMetadata{
		Host: "fileserver.example.test", Share: "felles",
		FilePath: filePath, Name: name, Extension: filepath.Ext(name), Size: int64(len(content)),
	}
	return engine.Evaluate(meta, []byte(content)).Findings
}

func sensitiveFindings(findings []Finding) []Finding {
	var out []Finding
	for _, finding := range findings {
		if finding.Category == "sensitive-personal-data" {
			out = append(out, finding)
		}
	}
	return out
}

func TestSensitiveFolderSummaryOncePerFolder(t *testing.T) {
	engine := newNoiseEngine(t)
	var paths []string
	for i := 0; i < 25; i++ {
		paths = append(paths, fmt.Sprintf("Helse og omsorg/Barneverntjenesten/Saker/2024/sak-%02d.docx", i))
	}
	// A nested folder that matches the same rule stays inside the outer one.
	paths = append(paths, "Helse og omsorg/Barneverntjenesten/Barnevernvakt/logg.txt")

	build := func(order []string) []Finding {
		tracker := engine.NewSensitiveFolderTracker()
		if tracker == nil {
			t.Fatal("default rules have no path rules")
		}
		for _, p := range order {
			tracker.Observe(p)
		}
		return tracker.Findings(FileMetadata{Host: "fileserver.example.test", Share: "felles"})
	}
	findings := build(paths)
	if len(findings) != 1 {
		t.Fatalf("want one folder summary, got %d: %+v", len(findings), findings)
	}
	got := findings[0]
	if got.RuleID != "path.sensitive_child_welfare_folder" || got.FilePath != "Helse og omsorg/Barneverntjenesten" {
		t.Fatalf("unexpected summary %s at %q", got.RuleID, got.FilePath)
	}
	if !got.Actionable || got.Severity != "critical" || got.ConfidenceScore < 70 {
		t.Fatalf("folder summary must be actionable critical, got actionable=%v severity=%s score=%d triage=%s", got.Actionable, got.Severity, got.ConfidenceScore, got.TriageClass)
	}
	if !strings.HasPrefix(got.Context, "26 files below Helse og omsorg/Barneverntjenesten; first 20:") {
		t.Fatalf("unexpected context: %q", got.Context)
	}
	if lines := strings.Split(got.Context, "\n"); len(lines) != 21 || lines[1] != "Helse og omsorg/Barneverntjenesten/Barnevernvakt/logg.txt" {
		t.Fatalf("sample must be the 20 smallest paths, got %q", got.Context)
	}

	// The walk order must not change the result (resume, server ordering).
	reversed := append([]string{}, paths...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	again := build(reversed)
	if len(again) != 1 || again[0].Context != got.Context || again[0].ConfidenceScore != got.ConfidenceScore {
		t.Fatalf("summary depends on walk order:\n%+v\n%+v", got, again)
	}
}

func TestSensitiveFolderAreas(t *testing.T) {
	engine := newNoiseEngine(t)
	cases := map[string]string{
		"Psykisk helse og rus/Brukere/a.docx":        "path.sensitive_mental_health_folder",
		"Helse/BUP/henvisninger/b.pdf":               "path.sensitive_mental_health_folder",
		"Helsestasjonen/2023/c.docx":                 "path.sensitive_health_records_folder",
		"NAV/Sosialtjenesten/d.xlsx":                 "path.sensitive_social_services_folder",
		"Skole/PP-tjenesten/e.docx":                  "path.sensitive_special_education_folder",
		"Krisesenteret/Beboere/f.docx":               "path.sensitive_crisis_shelter_folder",
		"Ruskonsulent/g.docx":                        "path.sensitive_substance_abuse_folder",
		"Oppvekst/Fosterhjem/h.docx":                 "path.sensitive_child_welfare_folder",
		"Oppvekst/Barnevern - Familia eksport/i.csv": "path.sensitive_child_welfare_folder",
	}
	for filePath, want := range cases {
		tracker := engine.NewSensitiveFolderTracker()
		tracker.Observe(filePath)
		findings := tracker.Findings(FileMetadata{Host: "h", Share: "s"})
		if len(findings) != 1 || findings[0].RuleID != want {
			t.Errorf("%s: want %s, got %+v", filePath, want, findings)
		}
	}
}

func TestSensitiveFolderIgnoresLookalikes(t *testing.T) {
	engine := newNoiseEngine(t)
	tracker := engine.NewSensitiveFolderTracker()
	for _, filePath := range []string{
		"web/src/components/nav/menu.js",
		"Lang/rus/strings.txt",
		"Presentasjoner/PPT/kickoff.pptx",
		"HMS/Helse miljø og sikkerhet/vernerunde.docx",
		"Prosjekt/Navigasjon/kart.pdf",
		"Barnevern.docx", // a file name is not a folder
		"Windows/System32/drivers/etc/hosts",
	} {
		tracker.Observe(filePath)
	}
	if findings := tracker.Findings(FileMetadata{Host: "h", Share: "s"}); len(findings) != 0 {
		t.Fatalf("unexpected folder findings: %+v", findings)
	}
}

func TestSensitiveCaseFileByContent(t *testing.T) {
	engine := newNoiseEngine(t)
	content := "Bekymringsmelding til barneverntjenesten\nBarnets navn: Syntetisk Testbarn\nFødselsnummer: SYNTETISK-01\n"
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Diverse/notat.txt", content))
	if len(findings) != 1 {
		t.Fatalf("want one case-file finding, got %+v", findings)
	}
	got := findings[0]
	if !got.Actionable || got.Severity != "critical" || !findingHasTag(got, tagSensitiveCaseFile) {
		t.Fatalf("case file must be actionable critical, got actionable=%v severity=%s tags=%v", got.Actionable, got.Severity, got.Tags)
	}
}

func TestSensitiveTopicOnlyIsReview(t *testing.T) {
	engine := newNoiseEngine(t)
	content := "Referat fra budsjettmøtet\nBarnevernets budsjett for 2025 ble gjennomgått.\n"
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Møter/referat.txt", content))
	if len(findings) != 1 {
		t.Fatalf("want one review finding, got %+v", findings)
	}
	if findings[0].Actionable || findings[0].Severity != "medium" {
		t.Fatalf("topic-only mention must be review, got actionable=%v severity=%s", findings[0].Actionable, findings[0].Severity)
	}
}

func TestSensitiveCaseFieldsAloneAreIgnored(t *testing.T) {
	engine := newNoiseEngine(t)
	content := "Ansattopplysninger\nFødselsnummer: SYNTETISK-02\nSaksnummer: 2024/17\n"
	if findings := sensitiveFindings(evaluateSensitive(t, engine, "HR/ansatt.txt", content)); len(findings) != 0 {
		t.Fatalf("person fields without a sensitive subject must not be reported: %+v", findings)
	}
}

func TestSensitiveFolderFilesOnlyReportedAsCaseFiles(t *testing.T) {
	engine := newNoiseEngine(t)
	if findings := sensitiveFindings(evaluateSensitive(t, engine, "Barnevern/brev.txt", "Informasjon om barnevernet.\n")); len(findings) != 0 {
		t.Fatalf("topic-only file in a sensitive folder is covered by the folder summary: %+v", findings)
	}
	if findings := sensitiveFindings(evaluateSensitive(t, engine, "Barnevern/Bekymringsmelding 12.docx", "")); len(findings) != 0 {
		t.Fatalf("case-document name in a sensitive folder is covered by the folder summary: %+v", findings)
	}
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Barnevern/sak.txt", "Notat\nFødselsnummer: SYNTETISK-03\n"))
	if len(findings) != 1 || !findings[0].Actionable || findings[0].Severity != "critical" {
		t.Fatalf("person fields in a sensitive folder make a case file: %+v", findings)
	}
}

func TestSensitiveCaseDocumentNames(t *testing.T) {
	engine := newNoiseEngine(t)
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Felles/Skannet/Bekymringsmelding Syntetisk.pdf", ""))
	if len(findings) != 1 || !findings[0].Actionable || findings[0].Severity != "critical" {
		t.Fatalf("case document name must be actionable critical: %+v", findings)
	}
	for _, filePath := range []string{
		"Felles/Maler/Bekymringsmelding.docx",
		"Felles/Mal - bekymringsmelding.docx",
		"Rutiner/Rutine for bekymringsmelding.pdf",
	} {
		findings := sensitiveFindings(evaluateSensitive(t, engine, filePath, ""))
		if len(findings) != 1 || findings[0].Actionable || findings[0].Severity != "medium" {
			t.Errorf("%s: templates and routines must be review: %+v", filePath, findings)
		}
	}
	if findings := sensitiveFindings(evaluateSensitive(t, engine, "Felles/Årsmelding barnevern 2024.pdf", "")); len(findings) != 1 || findings[0].Actionable {
		t.Fatalf("subject-only file name must be review: %+v", findings)
	}
}

func TestSensitiveCaseFileInsideDOCX(t *testing.T) {
	engine := newNoiseEngine(t)
	document := officefixture.DOCX(
		officefixture.Paragraph("Epikrise"),
		officefixture.Paragraph("Pasientens navn: Syntetisk Pasient"),
		officefixture.Paragraph("Diagnose: syntetisk"),
	)
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Diverse/dokument1.docx", string(document)))
	caseFiles := 0
	for _, finding := range findings {
		if findingHasTag(finding, tagSensitiveCaseFile) && finding.Actionable {
			caseFiles++
		}
	}
	if caseFiles != 1 {
		t.Fatalf("want one case file from the document text, got %+v", findings)
	}
}

// Shapes taken from public Norwegian web pages and law texts: they mention
// the person fields without being a case file.
func TestSensitivePublicTextIsNotACaseFile(t *testing.T) {
	engine := newNoiseEngine(t)
	cases := map[string]string{
		"lov/barnevernsloven.htm": "Barnevernstjenesten kan behandle opplysninger om navn, personnummer, adresse og helseforhold.\n",
		"web/barnevern.html":      `{"io_chat_peer_claim_name":"Navn:","io_chat_peer_claim_ssn":"Fødselsnummer:"} Meld bekymring til barnevernet.`,
		"Skjema/bekymring.txt":    "Bekymringsmelding til barnevernet\nBarnets navn:\nFødselsnummer:\n",
		"Info/fodselsnummer.txt":  "Barnevernet bruker fødselsnummer, D-nummer og navn; fødselsnummer er unikt.\n",
	}
	for filePath, content := range cases {
		for _, finding := range sensitiveFindings(evaluateSensitive(t, engine, filePath, content)) {
			if finding.Actionable || findingHasTag(finding, tagSensitiveCaseFile) {
				t.Errorf("%s: public or blank text must stay review: %s actionable=%v match=%q", filePath, finding.RuleID, finding.Actionable, finding.Match)
			}
		}
	}
	// Real exports keep working: a semicolon header row and a comma CSV.
	for filePath, content := range map[string]string{
		"Eksport/barnevern.csv": "Fødselsnummer;Navn;Barnevernstiltak\n00000000000;Syntetisk;fosterhjem\n",
		"Eksport/epikrise.csv":  "navn,fnr,epikrise\nSyntetisk,00000000000,syntetisk\n",
	} {
		findings := sensitiveFindings(evaluateSensitive(t, engine, filePath, content))
		if len(findings) != 1 || !findingHasTag(findings[0], tagSensitiveCaseFile) {
			t.Errorf("%s: export must be a case file: %+v", filePath, findings)
		}
	}
}

func TestSensitiveBareDocumentNameIsReview(t *testing.T) {
	engine := newNoiseEngine(t)
	for _, filePath := range []string{"Felles/Epikrise.docx", "Felles/Individuell_opplæringsplan.pdf", "Felles/Kopi av bekymringsmelding.docx"} {
		findings := sensitiveFindings(evaluateSensitive(t, engine, filePath, ""))
		if len(findings) != 1 || findings[0].Actionable {
			t.Errorf("%s: bare document type must be review: %+v", filePath, findings)
		}
	}
	for _, filePath := range []string{"Felles/Epikrise 2024-03-01.docx", "Felles/Bekymringsmelding - Syntetisk Testbarn.docx"} {
		findings := sensitiveFindings(evaluateSensitive(t, engine, filePath, ""))
		if len(findings) != 1 || !findings[0].Actionable {
			t.Errorf("%s: personal case document must be actionable: %+v", filePath, findings)
		}
	}
	findings := sensitiveFindings(evaluateSensitive(t, engine, "Felles/Fylkesnemnda for barnevern og sosiale saker.pdf", ""))
	if len(findings) != 1 || findings[0].Actionable {
		t.Fatalf("an institution name is a subject, not a case document: %+v", findings)
	}
}

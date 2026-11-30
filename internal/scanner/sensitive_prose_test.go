package scanner

import "testing"

func sensitiveCaseFile(findings []Finding) bool {
	for _, finding := range sensitiveFindings(findings) {
		if finding.Actionable {
			return true
		}
	}
	return false
}

// Encyclopedia and regulator pages about fødselsnummer and personvern use
// the person-field labels in prose and keyword lists; they are not case files.
func TestSensitiveCaseFieldsInProseAreNotCaseFiles(t *testing.T) {
	engine := newNoiseEngine(t)
	subject := "Barnevernet og helsetjenesten behandler opplysninger om barn og pasienter.\n"
	for _, content := range []string{
		subject + "De seks første sifrene angir normalt fødselsdato: dag, måned og år.\n",
		subject + "<meta name=\"keywords\" content=\"anonymisering;behandlingsgrunnlag;databehandler;dpia;etterlevelse;forhåndsdrøftelse;formålsbestemthet;forordning;gdpr;grooming;helseopplysning;innebygd personvern;fødselsnummer;samtykke\">\n",
	} {
		if sensitiveCaseFile(evaluateSensitive(t, engine, "Fagstoff/personvern.html", content)) {
			t.Errorf("prose reported as a case file: %q", content)
		}
	}
}

// Case files keep their person fields, including masked and synthetic
// values and fields that follow other fields on the same line.
func TestSensitiveCaseFieldsInCaseFiles(t *testing.T) {
	engine := newNoiseEngine(t)
	for _, content := range []string{
		"Notat\nFødselsnummer: skjermet\n",
		"Barnets navn: Testbarn Syntetisk, fødselsnummer: 01020312345\n",
		"Melding fra skolen om barnet, født: 01.02.2015\n",
		"navn;fnr;adresse\nTestbarn Syntetisk;01020312345;Testveien 1\n",
	} {
		if !sensitiveCaseFile(evaluateSensitive(t, engine, "Barnevern/sak.txt", content)) {
			t.Errorf("case file not reported: %q", content)
		}
	}
}

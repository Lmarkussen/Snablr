package scanner

import "testing"

func TestNorwegianCredentialListFileNames(t *testing.T) {
	engine := newNoiseEngine(t)
	ruleFor := func(name string) map[string]bool {
		found := map[string]bool{}
		for _, finding := range evaluateSensitive(t, engine, "Felles/"+name, "") {
			for _, id := range finding.MatchedRuleIDs {
				found[id] = true
			}
		}
		return found
	}
	for _, name := range []string{"Brukernavn og passord.xlsx", "Pinkoder.xlsx", "Alarmkoder bygg A.xlsx", "Kodeordliste.txt", "tilgangskoder.csv"} {
		if !ruleFor(name)["filename.norwegian_password_list_keywords"] {
			t.Errorf("%s must match the Norwegian password list rule", name)
		}
	}
	for _, name := range []string{"Kodeord.txt", "Hemmelig.docx", "pinkode.txt"} {
		if !ruleFor(name)["filename.norwegian_credential_review_keywords"] {
			t.Errorf("%s must match the Norwegian credential review rule", name)
		}
	}
	for _, name := range []string{"Postkoder.xlsx", "Feilkoder.csv", "Rabattkoder.xlsx", "Pinkoderegler.pdf", "Hemmelighold av personopplysninger.pdf"} {
		found := ruleFor(name)
		if found["filename.norwegian_password_list_keywords"] || found["filename.norwegian_credential_review_keywords"] {
			t.Errorf("%s must not match a Norwegian credential rule: %v", name, found)
		}
	}
}

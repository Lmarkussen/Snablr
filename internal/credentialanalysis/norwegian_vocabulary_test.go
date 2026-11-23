package credentialanalysis

import "testing"

func TestNorwegianSynonymFieldRoles(t *testing.T) {
	passwords := []string{
		"Kodeord", "kodeordet", "Pinkode", "pin_kode", "PIN-kode", "Tilgangskode", "tilgangs_kode",
		"Adgangskode", "Sikkerhetskode", "Engangskode", "Engangspassord", "Alarmkode", "alarm_kode", "Dørkode",
	}
	for _, key := range passwords {
		if role := ClassifyFieldName(key); role != FieldRolePassword {
			t.Errorf("%q classified as %v, want password", key, role)
		}
	}
	for _, key := range []string{"BrukerID", "brukerid", "Brukerident", "Påloggingsid"} {
		if role := ClassifyFieldName(key); role != FieldRoleIdentity {
			t.Errorf("%q classified as %v, want identity", key, role)
		}
	}
	for _, key := range []string{"Hemmelighet", "api_nøkkel", "Apinøkkel", "tilgangsnøkkel"} {
		if !isSecretKey(key) {
			t.Errorf("%q must be a secret key", key)
		}
	}
	// "kode" alone is a postal, product or error code; "nøkkel" alone a
	// physical key or a lookup key.
	for _, key := range []string{"Kode", "Postkode", "Feilkode", "Produktkode", "Nøkkel", "Nøkkelnummer", "Lisensnøkkel"} {
		if ClassifyFieldName(key) == FieldRolePassword || isSecretKey(key) {
			t.Errorf("%q must not be a secret", key)
		}
	}
}

func TestNorwegianSynonymsHarvested(t *testing.T) {
	cases := []struct {
		name, text, value, identity string
		verification                Verification
	}{
		{"notat.txt", "Brukernavn: ola.nordmann\nKodeord: Vinter2025!\n", "Vinter2025!", "ola.nordmann", Confirmed},
		{"konto.txt", "BrukerID: svc_skanner2\nPassord: Sommer-2024\n", "Sommer-2024", "svc_skanner2", Confirmed},
		{"alarm.ini", "[alarm]\nalarm_kode=55190\n", "55190", "", Review},
		{"sentence.txt", "Kodeordet er; Synthetic-123!\n", "Synthetic-123!", "", Review},
	}
	for _, c := range cases {
		candidates := Harvest(HarvestInput{Path: "x/" + c.name, Content: []byte(c.text)})
		found := false
		for _, candidate := range candidates {
			if candidate.Value == c.value && candidate.Identity == c.identity && candidate.Verification == c.verification {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %s %q/%q, got %+v", c.name, c.verification, c.identity, c.value, candidates)
		}
	}
}

func TestNorwegianPlaceholdersAreNotCredentials(t *testing.T) {
	for _, value := range []string{"ditt_passord", "DITT_PASSORD", "din_kode", "ENDRE_MEG", "erstatt_meg", "eksempel", "dittpassord"} {
		if !IsPlaceholderValue(value) {
			t.Errorf("%q must be a placeholder", value)
		}
	}
	for _, value := range []string{"Vinter2025!", "Dinosaur-77", "Erstatning2024!"} {
		if IsPlaceholderValue(value) {
			t.Errorf("%q must not be a placeholder", value)
		}
	}
}

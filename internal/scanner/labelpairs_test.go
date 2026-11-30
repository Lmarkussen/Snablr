package scanner

import "testing"

// Password notes with "<system>: <user> / <password>" lines and delimited
// credential tables in .txt files are actionable confirmed credentials.
func TestLabelledPairsAndTextTablesAreActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	for _, test := range []struct{ path, content string }{
		{"drift/passwords.txt", "ESXi: root_ops / Esx-Scan-Test-052\n"},
		{"IT/kontoer.txt", "brukernavn;passord\nlager01;Lager-Scan-Test-053\n"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); !got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("no actionable confirmed credential; rules=%v actionable=%v", got.rules, got.actionable)
			}
		})
	}
}

func TestLabelledPairsNegativeControls(t *testing.T) {
	engine := newNoiseEngine(t)
	for _, test := range []struct{ path, content string }{
		{"notes/inventory.txt", "Model: HP-ProLiant / DL380-G10\n"},
		{"IT/telefonliste.txt", "brukernavn;telefon\nlager01;55512345\n"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("non-credential text became an actionable credential; rules=%v", got.rules)
			}
		})
	}
}

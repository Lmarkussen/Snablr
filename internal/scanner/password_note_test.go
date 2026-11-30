package scanner

import "testing"

// After a bare space, a password note needs a value with a digit or symbol;
// prose that ends in "password <word>" is not a note.
func TestPasswordNoteValueIndicators(t *testing.T) {
	engine := newNoiseEngine(t)
	const rule = "content.password_note_value_indicators"
	for _, note := range []string{
		"vpn password Sommer2024\n",
		"wifi password a1bc\n",
		"admin password Hemmelig!\n",
		"the router password #Kx9q\n",
		"Passordet er; Vinter123\n",
	} {
		if got := outcomeAt(t, engine, "notes/readme.txt", note); !got.rules[rule] {
			t.Errorf("password note not reported: %q", note)
		}
	}
	for _, prose := range []string{
		"Create a file like: machine example login you password yours\n",
		"Remember to change the password yourself.\n",
		"we discussed the password policy.\n",
		"see password (below)\n",
	} {
		if got := outcomeAt(t, engine, "notes/readme.txt", prose); got.rules[rule] {
			t.Errorf("prose reported as a password note: %q", prose)
		}
	}
}

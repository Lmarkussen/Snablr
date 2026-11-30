package scanner

import "testing"

// A MobaXterm.ini with saved passwords is reported like other remote-access
// client stores; one without saved passwords only by its name.
func TestMobaXtermIniSavedPasswords(t *testing.T) {
	engine := newNoiseEngine(t)
	saved := "[Misc]\r\nPasswordsInRegistry=0\r\n[Passwords]\r\nops_test@jump01.corp.example=Qk9Hd3Bfb2JlX2NpcGhlcnRleHQ=\r\n[Bookmarks]\r\nSubRep=\r\n"
	got := outcomeAt(t, engine, "Users/ops/Documents/MobaXterm/MobaXterm.ini", saved)
	if !got.rules["content.remote_access_saved_password"] || !got.rules["filename.remote_access_client_configs"] {
		t.Fatalf("saved MobaXterm passwords not reported; rules=%v", got.rules)
	}
	if got.actionable["credentialanalysis.confirmed_credential"] {
		t.Fatalf("encrypted MobaXterm password confirmed; rules=%v", got.rules)
	}
	empty := "[Misc]\r\nPasswordsInRegistry=0\r\n[Passwords]\r\n[Bookmarks]\r\nSubRep=\r\njump01=#109#0%jump01.corp.example%22%ops_test%%-1%-1\r\n"
	if got := outcomeAt(t, engine, "Users/ops/Documents/MobaXterm/MobaXterm.ini", empty); got.rules["content.remote_access_saved_password"] {
		t.Fatalf("MobaXterm.ini without saved passwords reported as saved password; rules=%v", got.rules)
	}
	other := "[Settings]\r\nadmin@corp.example=Qk9Hd3Bfb2JlX2NpcGhlcnRleHQ=\r\n"
	if got := outcomeAt(t, engine, "apps/settings.ini", other); got.rules["content.remote_access_saved_password"] {
		t.Fatalf("user@host line outside a [Passwords] section matched; rules=%v", got.rules)
	}
}

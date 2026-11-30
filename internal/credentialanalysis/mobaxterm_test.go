package credentialanalysis

import "testing"

const testMobaXtermIni = "[Misc]\r\nPasswordsInRegistry=0\r\n[Passwords]\r\nops_test@jump01.corp.example=Qk9Hd3Bfb2JlX2NpcGhlcnRleHQ=\r\nssh22:root_test@db01=Uk9PVF9wcm9iZV9jaXBoZXI=\r\nnot-an-account=QUJDREVGR0hJSktM\r\n[Credentials]\r\nDomainAdmin=CORP\\adm_test:QURNX3Byb2JlX2NpcGhlcg==\r\n[Bookmarks]\r\nSubRep=\r\njump01=#109#0%jump01.corp.example%22%ops_test%%-1%-1%%%22%%0%0%0%%%-1%0%0%0\r\n"

func TestHarvestMobaXtermIni(t *testing.T) {
	want := map[string]string{
		"ops_test@jump01.corp.example": "Qk9Hd3Bfb2JlX2NpcGhlcnRleHQ=",
		"root_test@db01":               "Uk9PVF9wcm9iZV9jaXBoZXI=",
		`CORP\adm_test`:                "QURNX3Byb2JlX2NpcGhlcg==",
	}
	got := map[string]string{}
	for _, candidate := range harvestFile(t, `Users\ops\Documents\MobaXterm\MobaXterm.ini`, testMobaXtermIni) {
		if candidate.Verification != Review || !candidate.Encrypted {
			t.Errorf("MobaXterm password not encrypted review material: %#v", candidate)
		}
		got[candidate.Identity] = candidate.Value
	}
	for identity, value := range want {
		if got[identity] != value {
			t.Errorf("%s = %q, want %q (all: %v)", identity, got[identity], value, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected candidates: %v", got)
	}
}

// The section layout is read only from a file named MobaXterm.ini.
func TestMobaXtermSectionsOnlyInMobaXtermIni(t *testing.T) {
	for _, candidate := range harvestFile(t, "notes/settings.ini", testMobaXtermIni) {
		if candidate.Identity == "ops_test@jump01.corp.example" || candidate.Identity == `CORP\adm_test` {
			t.Fatalf("MobaXterm parser ran outside MobaXterm.ini: %#v", candidate)
		}
	}
}

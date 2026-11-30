package credentialanalysis

import "testing"

const regHeader = "Windows Registry Editor Version 5.00\r\n\r\n"

func TestHarvestRegistryExportStringValues(t *testing.T) {
	tests := []struct{ name, content, identity, value string }{
		{"Winlogon autologon", regHeader + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\r\n\"AutoAdminLogon\"=\"1\"\r\n\"DefaultUserName\"=\"kiosk_test\"\r\n\"DefaultDomainName\"=\"CORP\"\r\n\"DefaultPassword\"=\"Kiosk-Reg-Test-083!\"\r\n", "kiosk_test", "Kiosk-Reg-Test-083!"},
		{"application service account", regHeader + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Corp\\Agent]\r\n\"ServiceUser\"=\"agent_test\"\r\n\"ServicePassword\"=\"Agent-Reg-Test-084\"\r\n", "agent_test", "Agent-Reg-Test-084"},
		{"escaped backslash in the value", regHeader + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Corp\\Agent]\r\n\"UserName\"=\"CORP\\\\agent_test\"\r\n\"Password\"=\"Back\\\\slash-Reg-085\"\r\n", `CORP\agent_test`, `Back\slash-Reg-085`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, "SYSVOL/corp.example/scripts/settings.reg", test.content)
			if !findConfirmed(candidates, "password", test.identity, test.value) {
				t.Fatalf("confirmed %q / %q not harvested; got %#v", test.identity, test.value, candidates)
			}
		})
	}
}

func TestHarvestRegistryExportNegativeControls(t *testing.T) {
	tests := []struct{ name, content string }{
		{"shell folders", regHeader + "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders]\r\n\"AppData\"=hex(2):25,00,55,00,53,00,45,00,52,00,\\\r\n  50,00,00,00\r\n\"Personal\"=\"%USERPROFILE%\\\\Documents\"\r\n"},
		{"password policy values", regHeader + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\r\n\"PasswordExpiryWarning\"=dword:0000000e\r\n\"DefaultPassword\"=\"\"\r\n\"AutoAdminLogon\"=\"0\"\r\n"},
		{"keys from separate sections do not pair", regHeader + "[HKEY_CURRENT_USER\\Software\\A]\r\n\"UserName\"=\"split_user\"\r\n\r\n[HKEY_CURRENT_USER\\Software\\B]\r\n\"Description\"=\"Split-Reg-Test-086\"\r\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, "SYSVOL/corp.example/scripts/settings.reg", test.content) {
				if candidate.Verification == Confirmed {
					t.Errorf("confirmed: %#v", candidate)
				}
			}
		})
	}
}

// The encrypted VNC value is decrypted by the remote-store decoder; the
// string-value reader must not add the ciphertext as a review password.
func TestRegistryExportVNCKeyHasNoCiphertextCopy(t *testing.T) {
	content := regHeader + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\RealVNC\\vncserver]\r\n\"Password\"=\"dbd83cfd727a1458\"\r\n"
	for _, candidate := range harvestFile(t, "scripts/vnc.reg", content) {
		if candidate.Value == "dbd83cfd727a1458" {
			t.Fatalf("ciphertext harvested: %#v", candidate)
		}
	}
}

package scanner

import "testing"

// A Registry Editor export is actionable only for a credential recovered
// from it; a structurally valid export of ordinary settings is review
// material, even in SYSVOL scripts.
func TestRegistryExportTriage(t *testing.T) {
	engine := newNoiseEngine(t)
	header := "Windows Registry Editor Version 5.00\r\n\r\n"
	quiet := header + "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders]\r\n\"AppData\"=hex(2):25,00,55,00,53,00,45,00,52,00,\\\r\n  50,00,00,00\r\n\"Desktop\"=hex(2):25,00,55,00,53,00,45,00,00,00\r\n"
	if got := outcomeAt(t, engine, "SYSVOL/corp.example/scripts/Fix_folders.reg", quiet); got.actionable["windowsinspect.registry_export.structured"] {
		t.Fatalf("settings-only registry export is actionable; rules=%v", got.rules)
	}
	autologon := header + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\r\n\"AutoAdminLogon\"=\"1\"\r\n\"DefaultUserName\"=\"kiosk_test\"\r\n\"DefaultPassword\"=\"Kiosk-Scan-Test-087!\"\r\n"
	got := outcomeAt(t, engine, "SYSVOL/corp.example/scripts/autologon.reg", autologon)
	if !got.actionable["credentialanalysis.confirmed_credential"] || !got.actionable["windowsinspect.registry_export.structured"] {
		t.Fatalf("autologon export not actionable; rules=%v actionable=%v", got.rules, got.actionable)
	}
}

// A Group Policy Registry.pol that pushes autologon is an actionable
// confirmed credential.
func TestRegistryPolicyAutologonIsActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	record := func(name, value string) []byte {
		utf16z := func(text string) []byte {
			out := make([]byte, 0, len(text)*2+2)
			for _, character := range text {
				out = append(out, byte(character), 0)
			}
			return append(out, 0, 0)
		}
		data := utf16z(value)
		out := []byte{'[', 0}
		out = append(out, utf16z(`Software\Microsoft\Windows NT\CurrentVersion\Winlogon`)...)
		out = append(out, ';', 0)
		out = append(out, utf16z(name)...)
		out = append(out, ';', 0, 1, 0, 0, 0, ';', 0, byte(len(data)), 0, 0, 0, ';', 0)
		out = append(out, data...)
		return append(out, ']', 0)
	}
	content := append([]byte("PReg\x01\x00\x00\x00"), record("DefaultUserName", "kiosk_test")...)
	content = append(content, record("DefaultPassword", "Kiosk-Scan-Test-094!")...)
	got := outcomeAt(t, engine, "SYSVOL/corp.example/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Registry.pol", string(content))
	if !got.actionable["credentialanalysis.confirmed_credential"] {
		t.Fatalf("GPO autologon not actionable; rules=%v actionable=%v", got.rules, got.actionable)
	}
}

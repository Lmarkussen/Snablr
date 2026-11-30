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

package credentialanalysis

import (
	"encoding/binary"
	"math/rand"
	"testing"
	"unicode/utf16"
)

type policyRecord struct {
	key, name string
	valueType uint32
	data      []byte
}

func utf16z(value string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(value)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return append(out, 0, 0)
}

func policySZ(key, name, value string) policyRecord {
	return policyRecord{key, name, regSZ, utf16z(value)}
}

func buildRegistryPolicy(records ...policyRecord) []byte {
	out := append([]byte{}, registryPolicyHeader...)
	separator := []byte{';', 0}
	for _, record := range records {
		out = append(out, '[', 0)
		out = append(out, utf16z(record.key)...)
		out = append(out, separator...)
		out = append(out, utf16z(record.name)...)
		out = append(out, separator...)
		out = binary.LittleEndian.AppendUint32(out, record.valueType)
		out = append(out, separator...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(record.data)))
		out = append(out, separator...)
		out = append(out, record.data...)
		out = append(out, ']', 0)
	}
	return out
}

const (
	testWinlogonKey = `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
	testPolicyPath  = "SYSVOL/corp.example/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Registry.pol"
)

func harvestPolicy(t *testing.T, content []byte) []Candidate {
	t.Helper()
	return Harvest(HarvestInput{Content: content, Path: testPolicyPath})
}

func TestHarvestRegistryPolicy(t *testing.T) {
	tests := []struct {
		name     string
		content  []byte
		identity string
		value    string
	}{
		{"GPO autologon", buildRegistryPolicy(
			policySZ(testWinlogonKey, "AutoAdminLogon", "1"),
			policySZ(testWinlogonKey, "DefaultUserName", "kiosk_test"),
			policySZ(testWinlogonKey, "DefaultDomainName", "CORP"),
			policySZ(testWinlogonKey, "DefaultPassword", "Kiosk-Pol-Test-088!"),
		), "kiosk_test", "Kiosk-Pol-Test-088!"},
		{"application account as expandable strings", buildRegistryPolicy(
			policyRecord{`Software\Policies\Corp\Agent`, "ServiceUser", regExpandSZ, utf16z("agent_test")},
			policyRecord{`Software\Policies\Corp\Agent`, "ServicePassword", regExpandSZ, utf16z("Agent-Pol-Test-089")},
		), "agent_test", "Agent-Pol-Test-089"},
		{"values after DWORD and control records", buildRegistryPolicy(
			policyRecord{`Software\Policies\Microsoft\Windows\System`, "EnableSmartScreen", 4, []byte{1, 0, 0, 0}},
			policyRecord{testWinlogonKey, "**del.LegalNoticeText", regSZ, utf16z(" ")},
			policySZ(testWinlogonKey, "DefaultUserName", "lobby_test"),
			policySZ(testWinlogonKey, "DefaultPassword", "Lobby-Pol-Test-090"),
		), "lobby_test", "Lobby-Pol-Test-090"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestPolicy(t, test.content)
			if !findConfirmed(candidates, "password", test.identity, test.value) {
				t.Fatalf("confirmed %q / %q not harvested; got %#v", test.identity, test.value, candidates)
			}
		})
	}
}

func TestHarvestRegistryPolicyNegativeControls(t *testing.T) {
	full := buildRegistryPolicy(
		policySZ(testWinlogonKey, "DefaultUserName", "kiosk_test"),
		policySZ(testWinlogonKey, "DefaultPassword", "Kiosk-Pol-Test-091!"),
	)
	tests := []struct {
		name    string
		content []byte
	}{
		{"settings without credentials", buildRegistryPolicy(
			policySZ(`Software\Policies\Microsoft\Windows\Control Panel\Desktop`, "ScreenSaveTimeOut", "900"),
			policyRecord{`Software\Policies\Microsoft\Windows\System`, "DisableCMD", 4, []byte{1, 0, 0, 0}},
		)},
		{"deleted value", buildRegistryPolicy(
			policySZ(testWinlogonKey, "DefaultUserName", "kiosk_test"),
			policyRecord{testWinlogonKey, "**del.DefaultPassword", regSZ, utf16z(" ")},
		)},
		{"truncated inside the password record", full[:len(full)-12]},
		{"size beyond the end of the file", func() []byte {
			broken := buildRegistryPolicy(policySZ(testWinlogonKey, "DefaultPassword", "Kiosk-Pol-Test-092"))
			binary.LittleEndian.PutUint32(broken[len(broken)-len(utf16z("Kiosk-Pol-Test-092"))-8:], 0x7fffffff)
			return broken
		}()},
		{"header only", registryPolicyHeader},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestPolicy(t, test.content) {
				if candidate.Verification == Confirmed {
					t.Errorf("confirmed: %#v", candidate)
				}
			}
		})
	}
}

// Random bytes after a valid header must never panic or loop.
func TestParseRegistryPolicyRandomInput(t *testing.T) {
	random := rand.New(rand.NewSource(93))
	for iteration := 0; iteration < 2000; iteration++ {
		data := make([]byte, random.Intn(512))
		random.Read(data)
		if iteration%2 == 0 {
			for index := 0; index+1 < len(data); index += 7 {
				data[index], data[index+1] = '[', 0
			}
		}
		parseRegistryPolicy(append(append([]byte{}, registryPolicyHeader...), data...))
	}
}

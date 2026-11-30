package scanner

import (
	"strings"
	"testing"
)

// Recovered Cisco IOS passwords and SNMP communities are actionable.
func TestCiscoConfigCredentialsAreActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	base := "version 15.2\nhostname edge-test01\n!\n%s\n!\ninterface GigabitEthernet0/1\n!\nline vty 0 4\n!\nend\n"
	for _, test := range []struct{ name, line string }{
		{"type 7", "username swops privilege 15 password 7 0822455D0A16"},
		{"snmp", "snmp-server community Snmp-Scan-Test-072 RW"},
	} {
		t.Run(test.name, func(t *testing.T) {
			content := fmtCisco(base, test.line)
			if got := outcomeAt(t, engine, "netbackup/edge-test01.cfg", content); !got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("no actionable confirmed credential; rules=%v actionable=%v", got.rules, got.actionable)
			}
		})
	}
}

// A hash-only configuration is not an actionable confirmed credential.
func TestCiscoHashOnlyConfigIsNotConfirmed(t *testing.T) {
	engine := newNoiseEngine(t)
	content := fmtCisco("version 15.2\nhostname edge-test01\n!\n%s\n!\nline vty 0 4\n!\nend\n", "enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM")
	if got := outcomeAt(t, engine, "netbackup/edge-test01.cfg", content); got.actionable["credentialanalysis.confirmed_credential"] {
		t.Fatalf("hash became an actionable confirmed credential; rules=%v", got.rules)
	}
}

func fmtCisco(base, line string) string {
	return strings.Replace(base, "%s", line, 1)
}

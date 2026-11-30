package credentialanalysis

import (
	"fmt"
	"strings"
	"testing"
)

// encodeCiscoType7 is the inverse of decodeCiscoType7 for building fixtures.
func encodeCiscoType7(plain string, offset int) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "%02d", offset)
	for index := 0; index < len(plain); index++ {
		fmt.Fprintf(&builder, "%02X", plain[index]^ciscoType7Xlat[(offset+index)%len(ciscoType7Xlat)])
	}
	return builder.String()
}

func TestDecodeCiscoType7(t *testing.T) {
	// The reference value from Cisco documentation.
	if plain, ok := decodeCiscoType7("0822455D0A16"); !ok || plain != "cisco" {
		t.Fatalf("decode = %q, %v", plain, ok)
	}
	for _, plain := range []string{"Sw-Type7-Test-061!", "a b;c#d", "x1y2"} {
		for _, offset := range []int{0, 7, 15} {
			if got, ok := decodeCiscoType7(encodeCiscoType7(plain, offset)); !ok || got != plain {
				t.Errorf("round trip %q offset %d = %q, %v", plain, offset, got, ok)
			}
		}
	}
	for _, bad := range []string{"", "08", "0822455D0A1", "9922455D0A16", "08ZZ455D0A16"} {
		if got, ok := decodeCiscoType7(bad); ok {
			t.Errorf("decoded invalid %q as %q", bad, got)
		}
	}
}

func ciscoFixture(lines ...string) string {
	return "version 15.2\nhostname edge-test01\n!\n" + strings.Join(lines, "\n") + "\n!\ninterface GigabitEthernet0/1\n no shutdown\n!\nline vty 0 4\n login local\n!\nend\n"
}

func TestHarvestCiscoConfig(t *testing.T) {
	tests := []struct{ name, content, credentialType, identity, value string }{
		{"enable password type 7", ciscoFixture("enable password 7 " + encodeCiscoType7("En-Type7-Test-062", 3)), "password", "enable", "En-Type7-Test-062"},
		{"enable password plaintext", ciscoFixture("enable password En-Plain-Test-063"), "password", "enable", "En-Plain-Test-063"},
		{"local user type 7", ciscoFixture("username swops privilege 15 password 7 " + encodeCiscoType7("User-Type7-Test-064", 11)), "password", "swops", "User-Type7-Test-064"},
		{"local user plaintext type 0", ciscoFixture("username backup_ro password 0 User-Plain-Test-065"), "password", "backup_ro", "User-Plain-Test-065"},
		{"SNMP community", ciscoFixture("snmp-server community Snmp-Test-066 RW 99"), "secret", "snmp-rw", "Snmp-Test-066"},
		{"SNMP community without access keyword", ciscoFixture("snmp-server community SnmpRo-Test-067"), "secret", "snmp-ro", "SnmpRo-Test-067"},
		{"TACACS key type 7", ciscoFixture("tacacs-server host 192.0.2.10 key 7 " + encodeCiscoType7("Tacacs-Test-068", 5)), "secret", "aaa-server", "Tacacs-Test-068"},
		{"RADIUS server block key", ciscoFixture("radius server NPS01\n address ipv4 192.0.2.20 auth-port 1812\n key Radius-Test-069"), "secret", "aaa-server", "Radius-Test-069"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, "netbackup/edge-test01-confg", test.content)
			if !findConfirmed(candidates, test.credentialType, test.identity, test.value) {
				t.Fatalf("confirmed %s %q / %q not harvested; got %#v", test.credentialType, test.identity, test.value, candidates)
			}
		})
	}
}

func TestCiscoHashesAreReview(t *testing.T) {
	content := ciscoFixture(
		"enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0",
		"username adm_test secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM",
	)
	hashes := 0
	for _, candidate := range harvestFile(t, "netbackup/edge.cfg", content) {
		if candidate.Verification == Confirmed {
			t.Errorf("hash confirmed: %#v", candidate)
		}
		if candidate.CredentialType == "hash" && candidate.Verification == Review {
			hashes++
		}
	}
	if hashes != 2 {
		t.Fatalf("got %d review hashes, want 2", hashes)
	}
}

func TestHarvestCiscoConfigNegativeControls(t *testing.T) {
	tests := []struct {
		name, path, content string
		reject              []string
	}{
		{"single command in a note", "notes/switch.txt", "To set it: enable password Note-Only-070\nsnmp-server community NoteComm-071 RO\n", []string{"Note-Only-070", "NoteComm-071"}},
		{"type 7 secret keyword is not decoded", "net/sw.cfg", ciscoFixture("enable secret 7 0822455D0A16"), []string{"cisco"}},
		{"invalid type 7 value", "net/sw.cfg", ciscoFixture("username swops password 7 ZZ22455D0A16"), []string{"ZZ22455D0A16"}},
		{"server key outside a server block", "net/sw.cfg", ciscoFixture("crypto isakmp policy 10\nkey chain OSPF\n key 1\n  key-string 7 0822455D0A16"), []string{"1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, test.path, test.content) {
				for _, bad := range test.reject {
					if candidate.Value == bad && candidate.Verification == Confirmed {
						t.Errorf("confirmed %q: %#v", bad, candidate)
					}
				}
			}
		})
	}
}

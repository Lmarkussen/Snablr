package credentialanalysis

import "testing"

func TestHarvestLabelledPairLines(t *testing.T) {
	tests := []struct{ name, path, content, identity, value string }{
		{"system label in a password file", "drift/passwords.txt", "ESXi: root_ops / Esx-Label-Test-041\nswitch core: netops / Sw#Label-042\n", "root_ops", "Esx-Label-Test-041"},
		{"comment character inside the password", "drift/passwords.txt", "switch core: netops / Sw#Label-042\n", "netops", "Sw#Label-042"},
		{"qualified identity", "IT/innlogging.txt", "vCenter: ops_admin@vsphere.example / Vc-Label-Test-043\n", "ops_admin@vsphere.example", "Vc-Label-Test-043"},
		{"credential label in an ordinary note", "notes/servere.txt", "printer01\n- Admin login: prn_admin / Prn-Label-044\n", "prn_admin", "Prn-Label-044"},
		{"PIN in a password file", "IT/passord.txt", "alarm panel: vakt01 / 4821\n", "vakt01", "4821"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, test.path, test.content)
			if !findConfirmed(candidates, "password", test.identity, test.value) {
				t.Fatalf("confirmed %q / %q not harvested; got %#v", test.identity, test.value, candidates)
			}
		})
	}
}

func TestHarvestLabelledPairLinesNegativeControls(t *testing.T) {
	tests := []struct {
		name, path, content string
		reject              []string
	}{
		{"versions without credential context", "notes/release.txt", "Version: v1.2b / v2.0b\n", []string{"v2.0b"}},
		{"hardware models without credential context", "notes/inventory.txt", "Model: HP-ProLiant / DL380-G10\nResolution: 1920x1080 / 1280x720\n", []string{"DL380-G10", "1280x720"}},
		{"words in a password file", "drift/passwords.txt", "Access: read / write\nShift: Monday / Friday\n", []string{"write", "Friday"}},
		{"format description in a password file", "drift/passwords.txt", "Format: user / password\n", []string{"password"}},
		{"paths in a password file", "drift/passwords.txt", "Backup: C:\\Data / D:\\Data\n", []string{"D:\\Data"}},
		{"URL in a password file", "drift/passwords.txt", "Portal: portal_user / https://portal.example/login\n", []string{"https://portal.example/login"}},
		{"numbers without a password file", "notes/login-stats.txt", "Logins: week12 / 4821\n", []string{"4821"}},
		{"not a .txt file", "src/app.md", "Login: md_user / Md-Label-045\n", []string{"Md-Label-045"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, test.path, test.content) {
				for _, bad := range test.reject {
					if candidate.Value == bad {
						t.Errorf("harvested %q: %#v", bad, candidate)
					}
				}
			}
		})
	}
}

func TestHarvestDelimitedTableInTextFile(t *testing.T) {
	tests := []struct{ name, path, content, identity, value string }{
		{"Norwegian semicolon table", "IT/kontoer.txt", "brukernavn;passord\nlager01;Lager-Csv-Test-046\nkantine;Kantine-Csv-047\n", "kantine", "Kantine-Csv-047"},
		{"comma table with extra columns", "export/accounts.txt", "server,username,password,comment\nsql01,sa_report,Sql-Csv-Test-048,old\n", "sa_report", "Sql-Csv-Test-048"},
		{"tab table", "export/users.txt", "user\tpassword\nscan_svc\tScan-Csv-Test-049\n", "scan_svc", "Scan-Csv-Test-049"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, test.path, test.content)
			if !findConfirmed(candidates, "password", test.identity, test.value) {
				t.Fatalf("confirmed %q / %q not harvested; got %#v", test.identity, test.value, candidates)
			}
		})
	}
}

func TestHarvestDelimitedTableInTextFileNegativeControls(t *testing.T) {
	tests := []struct {
		name, path, content string
		reject              []string
	}{
		{"table without a password column", "IT/telefonliste.txt", "brukernavn;telefon\nlager01;55512345\nkantine;55554321\n", []string{"55512345"}},
		{"two-column label/value text is left to CSV files", "notes/info.txt", "Username,lv_user\nPassword,Lv-Csv-Test-050\n", []string{"Lv-Csv-Test-050"}},
		{"header not on the first row", "notes/log.txt", "a;b\nuser;password\nlog_user;Log-Csv-Test-051\n", []string{"Log-Csv-Test-051"}},
		{"AD account export", "ad/users.txt", "SamAccountName,PasswordLastSet,PasswordNeverExpires,Enabled\nkari01,2024-03-01 10:22:01,False,True\n", []string{"2024-03-01 10:22:01", "False"}},
		{"prose with commas", "notes/minutes.txt", "We discussed the user, password, and policy changes.\nNo decisions, actions, or owners yet.\n", []string{"password", "actions"}},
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

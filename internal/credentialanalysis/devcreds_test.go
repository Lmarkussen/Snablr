package credentialanalysis

import (
	"encoding/base64"
	"strings"
	"testing"
)

func harvestFile(t *testing.T, filePath, content string) []Candidate {
	t.Helper()
	return Harvest(HarvestInput{Content: []byte(content), Path: filePath})
}

func findConfirmed(candidates []Candidate, credentialType, identity, value string) bool {
	for _, candidate := range candidates {
		if candidate.Verification == Confirmed && candidate.CredentialType == credentialType && candidate.Identity == identity && candidate.Value == value {
			return true
		}
	}
	return false
}

func TestHarvestDeveloperCredentialFiles(t *testing.T) {
	dockerAuth := base64.StdEncoding.EncodeToString([]byte("ci_builder:Docker-Test-021!"))
	npmAuth := base64.StdEncoding.EncodeToString([]byte("npm_publisher:Npm-Auth-Test-024!"))
	npmPassword := base64.StdEncoding.EncodeToString([]byte("Npm-Password-Test-025!"))
	tests := []struct {
		name           string
		path           string
		content        string
		credentialType string
		identity       string
		value          string
	}{
		{"netrc single line", "home/deploy/.netrc", "machine git.corp.example login git_mirror password Netrc-Test-013!\n", "password", "git_mirror", "Netrc-Test-013!"},
		{"netrc multi line", "home/ops/_netrc", "machine ftp.corp.example\n  login ftpsync\n  password Netrc-Test-014!\n\nmachine other.corp.example login nobody\n", "password", "ftpsync", "Netrc-Test-014!"},
		{"netrc default entry", "backup.zip!home/.netrc", "default login anonymous_svc password Netrc-Test-015!\n", "password", "anonymous_svc", "Netrc-Test-015!"},
		{"pgpass", "home/erp/.pgpass", "db01.corp.example:5432:erp:ledger_app:Pgpass-Test-016!\n", "password", "ledger_app", "Pgpass-Test-016!"},
		{"pgpass escaped colon", `Users\dba\AppData\Roaming\postgresql\pgpass.conf`, "*:*:*:report_ro:Pg\\:pass\\\\Test-017\n", "password", "report_ro", `Pg:pass\Test-017`},
		{"git credential store", "home/dev/.git-credentials", "https://git_mirror:Git%23Test-018%21@git.corp.example\n", "password", "git_mirror", "Git#Test-018!"},
		{"npmrc auth token", "home/dev/.npmrc", "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8\n", "token", "", "npm_Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8"},
		{"npmrc _auth", "home/dev/.npmrc", "_auth=" + npmAuth + "\n", "password", "npm_publisher", "Npm-Auth-Test-024!"},
		{"npmrc scoped _password", "home/dev/.npmrc", "//npm.corp.example/:username=npm_reader\n//npm.corp.example/:_password=" + npmPassword + "\n", "password", "npm_reader", "Npm-Password-Test-025!"},
		{"docker config auths", "Users/dev/.docker/config.json", `{"auths":{"registry.corp.example":{"auth":"` + dockerAuth + `"}}}`, "password", "ci_builder", "Docker-Test-021!"},
		{"wp-config database account", "www/intranet/wp-config.php", "<?php\ndefine('DB_NAME', 'wp_portalnet');\ndefine( 'DB_USER', 'wp_portal' );\ndefine('DB_PASSWORD', 'Wp-Config-Test-022!');\ndefine('DB_HOST', 'db02.corp.example');\n", "password", "wp_portal", "Wp-Config-Test-022!"},
		{"mysqldump attached password", "scripts/db-export.sh", "#!/bin/sh\nmysqldump -u dump_svc -pMysql-Test-019 --all-databases | gzip > /backup/all.sql.gz\n", "password", "dump_svc", "Mysql-Test-019"},
		{"mysql attached user and password", `tools\restore.cmd`, "\"C:\\Program Files\\MySQL\\bin\\mysql.exe\" -urestore_svc -pMysql-Test-020 erp < erp.sql\n", "password", "restore_svc", "Mysql-Test-020"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, test.path, test.content)
			if !findConfirmed(candidates, test.credentialType, test.identity, test.value) {
				t.Fatalf("confirmed %s %q / %q not harvested; got %#v", test.credentialType, test.identity, test.value, candidates)
			}
		})
	}
}

func TestHarvestDeveloperCredentialFilesNegativeControls(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		content string
		reject  []string
	}{
		{"wp-config sample placeholders", "www/wp-config-sample.php", "<?php\ndefine( 'DB_NAME', 'database_name_here' );\ndefine( 'DB_USER', 'username_here' );\ndefine( 'DB_PASSWORD', 'password_here' );\n", []string{"password_here", "username_here"}},
		{"wordpress salts are not accounts", "www/wp-config.php", "<?php\ndefine('AUTH_KEY', 'q:2[Lk9+vB#7|xT@e!mR4^zW6&nY0pC');\ndefine('NONCE_SALT', 'Hd8%Js3!Kf6@Lg1#Mz4$Nx7^Pc2&Qv5*');\n", []string{"q:2[Lk9+vB#7|xT@e!mR4^zW6&nY0pC", "Hd8%Js3!Kf6@Lg1#Mz4$Nx7^Pc2&Qv5*"}},
		{"npmrc environment references", "home/dev/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n_auth=${NPM_AUTH}\n", []string{"${NPM_TOKEN}", "${NPM_AUTH}"}},
		{"mysql bare -p prompts", "scripts/connect.sh", "mysql -u root -p erp_production\n", []string{"erp_production"}},
		{"mysql --password prompts", "scripts/connect.sh", "mysql --user=root --password erp_production\n", []string{"erp_production"}},
		{"docker auths without credentials", "Users/dev/.docker/config.json", `{"auths":{"registry.corp.example":{}},"credsStore":"desktop"}`, []string{"registry.corp.example", "desktop"}},
		{"netrc wording in a README", "docs/README.md", "Create a file like: machine example login you password yours\n", []string{"yours"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, test.path, test.content) {
				for _, bad := range test.reject {
					if candidate.Value == bad && candidate.Verification == Confirmed {
						t.Errorf("confirmed %q: %#v", bad, candidate)
					}
				}
				if strings.Contains(candidate.ValidationBasis, "netrc") || strings.Contains(candidate.ValidationBasis, "PostgreSQL") {
					t.Errorf("format parser ran outside its file: %#v", candidate)
				}
			}
		})
	}
}

// A line shaped like a pgpass entry in an ordinary text file is not parsed as
// one: the format is recognised only by the file name.
func TestPgpassFormatOnlyForPgpassFiles(t *testing.T) {
	for _, candidate := range harvestFile(t, "notes/servers.txt", "db01:5432:erp:ledger_app:Not-Pgpass-Test-026\n") {
		if candidate.ValidationBasis == pgpassBasis {
			t.Fatalf("pgpass parser ran on a .txt file: %#v", candidate)
		}
	}
}

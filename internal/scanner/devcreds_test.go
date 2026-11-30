package scanner

import (
	"encoding/base64"
	"testing"
)

// Credential files of Unix and developer tools are actionable confirmed
// credentials, not filename-only review material.
func TestDeveloperCredentialFilesAreActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	dockerAuth := base64.StdEncoding.EncodeToString([]byte("ci_builder:Docker-Scan-Test-031!"))
	for _, test := range []struct{ path, content string }{
		{"home/deploy/.netrc", "machine git.corp.example login git_mirror password Netrc-Scan-Test-027!\n"},
		{"home/erp/.pgpass", "db01.corp.example:5432:erp:ledger_app:Pgpass-Scan-Test-028!\n"},
		{"home/dev/.git-credentials", "https://git_mirror:Git-Scan-Test-029@git.corp.example\n"},
		{"home/dev/.npmrc", "//registry.npmjs.org/:_authToken=npm_Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8\n"},
		{"Users/dev/.docker/config.json", `{"auths":{"registry.corp.example":{"auth":"` + dockerAuth + `"}}}`},
		{"www/intranet/wp-config.php", "<?php\ndefine('DB_USER', 'wp_portal');\ndefine('DB_PASSWORD', 'Wp-Scan-Test-030!');\n"},
		{"scripts/db-export.sh", "mysqldump -u dump_svc -pMysql-Scan-Test-032 --all-databases > all.sql\n"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); !got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("no actionable confirmed credential; rules=%v actionable=%v", got.rules, got.actionable)
			}
		})
	}
}

// Placeholders and prompting command lines stay non-actionable.
func TestDeveloperCredentialFilesNegativeControls(t *testing.T) {
	engine := newNoiseEngine(t)
	for _, test := range []struct{ path, content string }{
		{"www/wp-config-sample.php", "<?php\ndefine( 'DB_USER', 'username_here' );\ndefine( 'DB_PASSWORD', 'password_here' );\n"},
		{"home/dev/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"},
		{"scripts/connect.sh", "mysql -u root -p erp_production\n"},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("placeholder or prompt became an actionable credential; rules=%v", got.rules)
			}
		})
	}
}

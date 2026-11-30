package credentialanalysis

import (
	"strings"
	"testing"
)

// Passwords may contain "#" and ";". Windows INI files have no inline
// comments, so such a value must be harvested whole.
func TestHarvestKeepsHashAndSemicolonInsideValues(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		content  string
		value    string
		identity string
	}{
		{
			name:     "Bootstrap.ini password with hash",
			path:     "Control/Bootstrap.ini",
			content:  "[Settings]\r\nPriority=Default\r\n\r\n[Default]\r\nDeployRoot=\\\\BUILD-SRV01\\DeploymentShare$\r\nUserDomain=CONTOSO\r\nUserID=deployuser\r\nUserPassword=Bootstrap#Test-007\r\nSkipBDDWelcome=YES\r\n",
			value:    "Bootstrap#Test-007",
			identity: "deployuser",
		},
		{
			name:     "Bootstrap.ini password with semicolon",
			path:     "Control/Bootstrap.ini",
			content:  "[Settings]\r\nPriority=Default\r\n\r\n[Default]\r\nUserDomain=CONTOSO\r\nUserID=deployuser\r\nUserPassword=Bootstrap;Test-008\r\n",
			value:    "Bootstrap;Test-008",
			identity: "deployuser",
		},
		{
			name:     "properties password with hash",
			path:     "conf/app.properties",
			content:  "db.url=jdbc:postgresql://db01.corp.example:5432/erp\ndb.username=svc_erp\ndb.password=Props#Test-009\n",
			value:    "Props#Test-009",
			identity: "svc_erp",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := Harvest(HarvestInput{Content: []byte(test.content), Path: test.path})
			for _, candidate := range candidates {
				if candidate.Value == test.value && candidate.Verification == Confirmed && candidate.Identity == test.identity {
					return
				}
			}
			t.Fatalf("confirmed %s / %q was not harvested; got %#v", test.identity, test.value, candidates)
		})
	}
}

// A "#" or ";" next to whitespace still ends the value: comments, separators
// and statement terminators never become part of a harvested value.
func TestHarvestStillEndsValuesAtSpacedCommentAndSeparator(t *testing.T) {
	content := strings.Join([]string{
		"[Default]",
		"password=Comment-Test-010 # rotated yearly",
		"user=admin; password=Separator-Test-011",
		`var password = "Code-Test-012";`,
		"password=#{deploy.password}",
		"",
	}, "\n")
	for _, candidate := range Harvest(HarvestInput{Content: []byte(content), Path: "notes/settings.ini"}) {
		for _, bad := range []string{"# rotated", "; password", `";`, "#{"} {
			if strings.Contains(candidate.Value, bad) || strings.Contains(candidate.Identity, bad) {
				t.Errorf("candidate kept %q in its text: %#v", bad, candidate)
			}
		}
	}
}

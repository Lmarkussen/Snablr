package scanner

import "testing"

// Refresh tokens and service principal secrets in Azure CLI caches are
// actionable confirmed credentials.
func TestAzureTokenCachesAreActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	refresh := "0." + "AXoAscanRefreshTokenValue077Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8"
	for _, test := range []struct{ path, content string }{
		{"Users/cloudops/.azure/accessTokens.json", `[{"userId":"az_reader@contoso.test","refreshToken":"` + refresh + `"}]`},
		{"home/cloudops/.azure/service_principal_entries.json", `[{"client_id":"3f2a9c1e-7b4d-4e8f-9a0b-1c2d3e4f5a6b","tenant":"9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b","client_secret":"Az~Scan.Principal_Secret-078Qx"}]`},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); !got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("no actionable confirmed credential; rules=%v actionable=%v", got.rules, got.actionable)
			}
		})
	}
}

package credentialanalysis

import (
	"strings"
	"testing"
)

// Fake fixtures, split so the source holds no complete token-shaped literal.
const (
	testAzureAccessToken  = "ey" + "J0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJ0ZXN0LWF1ZGllbmNlIn0.dGVzdC1zaWduYXR1cmUtMDcz"
	testAzureRefreshToken = "0." + "AXoAtestRefreshTokenValue074Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8"
	testMSALRefreshToken  = "1." + "AXoAtestMsalRefreshToken075Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8"
	testAzurePrincipalID  = "3f2a9c1e-7b4d-4e8f-9a0b-1c2d3e4f5a6b"
	testAzureTenantID     = "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
	testAzureClientSecret = "Az~Test.Principal_Secret-076Qx"
)

func TestHarvestAzureTokenCaches(t *testing.T) {
	tests := []struct {
		name, path, content, credentialType, identity, value string
	}{
		{"CLI refresh token", "Users/cloudops/.azure/accessTokens.json", `[{"tokenType":"Bearer","userId":"az_reader@contoso.test","accessToken":"` + testAzureAccessToken + `","refreshToken":"` + testAzureRefreshToken + `","_authority":"https://login.microsoftonline.com/common"}]`, "token", "az_reader@contoso.test", testAzureRefreshToken},
		{"CLI service principal", "Users/cloudops/.azure/accessTokens.json", `[{"servicePrincipalId":"` + testAzurePrincipalID + `","servicePrincipalTenant":"` + testAzureTenantID + `","accessToken":"` + testAzureClientSecret + `"}]`, "client_secret", testAzurePrincipalID, testAzureClientSecret},
		{"MSAL refresh token with account", "home/cloudops/.azure/msal_token_cache.json", `{"Account":{"a":{"home_account_id":"uid.tid","username":"az_reader@contoso.test"}},"RefreshToken":{"r":{"credential_type":"RefreshToken","home_account_id":"uid.tid","secret":"` + testMSALRefreshToken + `"}}}`, "token", "az_reader@contoso.test", testMSALRefreshToken},
		{"MSAL refresh token without account", "home/cloudops/.azure/msal_token_cache.json", `{"RefreshToken":{"r":{"credential_type":"RefreshToken","secret":"` + testMSALRefreshToken + `"}}}`, "token", "", testMSALRefreshToken},
		{"service principal entries", "home/cloudops/.azure/service_principal_entries.json", `[{"client_id":"` + testAzurePrincipalID + `","tenant":"` + testAzureTenantID + `","client_secret":"` + testAzureClientSecret + `"}]`, "client_secret", testAzurePrincipalID, testAzureClientSecret},
		{"Az PowerShell context", `Users\cloudops\.Azure\AzureRmContext.json`, `{"Contexts":{"Default":{"Account":{"Id":"` + testAzurePrincipalID + `","Type":"ServicePrincipal","ExtendedProperties":{"Tenants":"` + testAzureTenantID + `","ServicePrincipalSecret":"` + testAzureClientSecret + `"}}}}}`, "client_secret", testAzurePrincipalID, testAzureClientSecret},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := harvestFile(t, test.path, test.content)
			if !findConfirmed(candidates, test.credentialType, test.identity, test.value) {
				t.Fatalf("confirmed %s %q not harvested; got %#v", test.credentialType, test.identity, candidates)
			}
		})
	}
}

// Access tokens expire within hours: they stay review material, and the
// cache yields no unpaired fragments from the generic JSON reader.
func TestAzureAccessTokensAreReviewOnly(t *testing.T) {
	content := `{"Account":{"a":{"home_account_id":"uid.tid","username":"az_reader@contoso.test"}},"AccessToken":{"k":{"credential_type":"AccessToken","home_account_id":"uid.tid","secret":"` + testAzureAccessToken + `"}},"IdToken":{"i":{"credential_type":"IdToken","secret":"` + testAzureAccessToken + `"}}}`
	candidates := harvestFile(t, "home/cloudops/.azure/msal_token_cache.json", content)
	if len(candidates) != 1 {
		t.Fatalf("got %d candidates, want the access token only: %#v", len(candidates), candidates)
	}
	if candidate := candidates[0]; candidate.Verification != Review || candidate.Identity != "az_reader@contoso.test" || candidate.Value != testAzureAccessToken {
		t.Fatalf("access token = %#v", candidate)
	}
}

func TestAzureTokenCacheNegativeControls(t *testing.T) {
	tests := []struct{ name, path, content string }{
		{"user account without a secret", "Users/cloudops/.Azure/AzureRmContext.json", `{"Contexts":{"Default":{"Account":{"Id":"az_reader@contoso.test","Type":"User","ExtendedProperties":{"Tenants":"` + testAzureTenantID + `"}}}}}`},
		{"certificate principal", "home/cloudops/.azure/service_principal_entries.json", `[{"client_id":"` + testAzurePrincipalID + `","tenant":"` + testAzureTenantID + `","certificate":"/home/cloudops/sp.pem"}]`},
		{"empty cache", "home/cloudops/.azure/msal_token_cache.json", `{"AccessToken":{},"RefreshToken":{},"IdToken":{},"Account":{}}`},
		{"short refresh token", "Users/cloudops/.azure/accessTokens.json", `[{"userId":"az_reader@contoso.test","refreshToken":"short-value"}]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, test.path, test.content) {
				if candidate.Verification == Confirmed || strings.HasPrefix(candidate.ValidationBasis, "Azure") {
					t.Errorf("unexpected credential: %#v", candidate)
				}
			}
		})
	}
}

package credentialanalysis

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Fake fixtures, split into parts so the source never holds a complete
// token-shaped literal that secret scanners would report.
const (
	testGitHubToken   = "gh" + "p_R7tK2mQ9xV4bN8cL1zP5wJ3hF6dS0aG2yE4u"
	testGitHubPAT     = "gi" + "thub_pat_11ABCDE2F0Kq7Zr2Lm9Vb4_Nw8Hc3Tf6Yp1Js5Ga0Ke2Ld7Mx4Rq9Sv3Tw6Uy1Vz8Wa5Xb2Yc7Zd0Ae3Bf"
	testGitLabToken   = "gl" + "pat-Hq8Zr-Lm2Vb7_Nw3Hc9T"
	testNpmToken      = "np" + "m_Q8xZr2Lk5Vb7Nw3Hc9Tf1Ym4Pd6Js0Ga2Ke8"
	testSlackBotToken = "xo" + "xb-482913756201-5839201746385-Kq7Zr2Lm9Vb4Nw8Hc3Tf6Yp1"
	testStripeLiveKey = "sk" + "_live_51Hq8ZrLm2Vb7Nw3Hc9Tf1Ym4"
)

func testAzureAccountKey() string {
	key := make([]byte, 64)
	for index := range key {
		key[index] = byte(index*37 + 11)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestHarvestProviderTokens(t *testing.T) {
	azureKey := testAzureAccountKey()
	tests := []struct {
		name, path, content, credentialType, identity, value string
	}{
		{"GitHub token in .env", "webapp/.env", "GITHUB_TOKEN=" + testGitHubToken + "\n", "token", "", testGitHubToken},
		{"GitHub token in a note without a label", "notes/tokens.txt", "github: " + testGitHubToken + "\n", "token", "", testGitHubToken},
		{"GitHub fine-grained token", "ci/deploy.sh", "export GH_TOKEN=" + testGitHubPAT + "\n", "token", "", testGitHubPAT},
		{"GitLab token", "ci/.gitlab-token.txt", "token " + testGitLabToken + "\n", "token", "", testGitLabToken},
		{"npm token", "webapp/.env", "NPM_TOKEN=" + testNpmToken + "\n", "token", "", testNpmToken},
		{"Slack bot token", "bots/config.yml", "slack:\n  bot: " + testSlackBotToken + "\n", "token", "", testSlackBotToken},
		{"Stripe live key", "webapp/.env", "STRIPE_KEY=" + testStripeLiveKey + "\n", "secret_key", "", testStripeLiveKey},
		{"Azure Storage key in appsettings.json", "webapp/appsettings.json", `{"Storage":{"ConnectionString":"DefaultEndpointsProtocol=https;AccountName=corpfiles01;AccountKey=` + azureKey + `;EndpointSuffix=core.windows.net"}}`, "access_key", "corpfiles01", azureKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !findConfirmed(harvestFile(t, test.path, test.content), test.credentialType, test.identity, test.value) {
				t.Fatalf("confirmed %s %q not harvested", test.credentialType, test.value)
			}
		})
	}
}

func TestHarvestProviderTokensNegativeControls(t *testing.T) {
	tests := []struct{ name, path, content string }{
		{"GitHub placeholder", "docs/setup.md", "GITHUB_TOKEN=gh" + "p_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"},
		{"GitHub token of wrong length", "notes/tokens.txt", "gh" + "p_R7tK2mQ9xV4bN8cL1zP5wJ3hF6dS0aG2yE4\n"},
		{"Slack documentation sample", "docs/slack.md", "SLACK_BOT_TOKEN=xo" + "xb-not-a-real-token-this-will-not-work\n"},
		{"Stripe test key", "webapp/.env.test", "STRIPE_KEY=sk" + "_test_51Hq8ZrLm2Vb7Nw3Hc9Tf1Ym4\n"},
		{"Stripe placeholder", "docs/payments.md", "STRIPE_KEY=sk" + "_live_YOUR_SECRET_KEY_HERE\n"},
		{"Azure storage emulator", "webapp/appsettings.Development.json", `{"Storage":"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=` + azureEmulatorKey + `;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, candidate := range harvestFile(t, test.path, test.content) {
				if candidate.Verification == Confirmed && strings.HasPrefix(candidate.ValidationBasis, "recognised ") || candidate.ValidationBasis == "Azure Storage account key" {
					t.Errorf("placeholder or test value confirmed: %#v", candidate)
				}
			}
		})
	}
}

// Tokens inside vendored third-party code are documentation and fixtures:
// they stay review material.
func TestProviderTokenInThirdPartyLibraryIsReview(t *testing.T) {
	for _, candidate := range harvestFile(t, "app/node_modules/octokit/test/fixtures.js", "const token = '"+testGitHubToken+"'\n") {
		if candidate.Value == testGitHubToken && candidate.Verification == Confirmed {
			t.Fatalf("library token confirmed: %#v", candidate)
		}
	}
}

// A token in a TOKEN= assignment is reached by both the provider-format
// detector (confirmed) and the generic field harvester (review). Only the
// confirmed reading may leave the harvester, because the stored record is
// written once per credential and a later review copy would replace it.
func TestNoReviewCopyOfConfirmedProviderToken(t *testing.T) {
	content := "GITHUB_TOKEN=" + testGitHubToken + "\nNPM_TOKEN=" + testNpmToken + "\nSLACK_BOT_TOKEN=" + testSlackBotToken + "\n"
	confirmed := map[string]bool{}
	for _, candidate := range harvestFile(t, "webapp/.env", content) {
		if candidate.Verification == Confirmed {
			confirmed[candidate.Value] = true
			continue
		}
		switch candidate.Value {
		case testGitHubToken, testNpmToken, testSlackBotToken:
			t.Errorf("review copy of a confirmed token left the harvester: %#v", candidate)
		}
	}
	for _, token := range []string{testGitHubToken, testNpmToken, testSlackBotToken} {
		if !confirmed[token] {
			t.Errorf("token %.8s… not confirmed", token)
		}
	}
}

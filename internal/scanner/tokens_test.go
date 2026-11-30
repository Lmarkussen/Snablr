package scanner

import (
	"encoding/base64"
	"testing"
)

// Fake token fixtures are split into parts so the source never holds a
// complete token-shaped literal (push protection and secret scanners).
//
// Provider tokens with a fixed format are actionable on their own, wherever
// they appear; placeholders and test keys are not.
func TestProviderTokensAreActionable(t *testing.T) {
	engine := newNoiseEngine(t)
	key := make([]byte, 64)
	for index := range key {
		key[index] = byte(index*53 + 7)
	}
	azureKey := base64.StdEncoding.EncodeToString(key)
	for _, test := range []struct{ path, content string }{
		{"webapp/.env", "APP_ENV=production\nGITHUB_TOKEN=gh" + "p_R7tK2mQ9xV4bN8cL1zP5wJ3hF6dS0aG2yE4u\n"},
		{"notes/slack.txt", "bot token xo" + "xb-482913756201-5839201746385-Kq7Zr2Lm9Vb4Nw8Hc3Tf6Yp1\n"},
		{"webapp/.env", "STRIPE_KEY=sk" + "_live_51Hq8ZrLm2Vb7Nw3Hc9Tf1Ym4\n"},
		{"webapp/appsettings.json", `{"Storage":{"ConnectionString":"DefaultEndpointsProtocol=https;AccountName=corpfiles01;AccountKey=` + azureKey + `;EndpointSuffix=core.windows.net"}}`},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); !got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("no actionable confirmed credential; rules=%v actionable=%v", got.rules, got.actionable)
			}
		})
	}
	for _, test := range []struct{ path, content string }{
		{"docs/setup.md", "GITHUB_TOKEN=gh" + "p_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"},
		{"webapp/.env.test", "STRIPE_KEY=sk" + "_test_51Hq8ZrLm2Vb7Nw3Hc9Tf1Ym4\n"},
	} {
		t.Run("negative "+test.path, func(t *testing.T) {
			if got := outcomeAt(t, engine, test.path, test.content); got.actionable["credentialanalysis.confirmed_credential"] {
				t.Fatalf("placeholder or test key became actionable; rules=%v", got.rules)
			}
		})
	}
}

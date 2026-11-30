package credentialanalysis

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Provider tokens with a fixed, documented format are credentials on their own:
// the prefix, length and alphabet identify the issuing service, so no account
// field is needed to confirm them. They are recognised anywhere in text, not
// only in assignments, because they are routinely pasted into notes and
// scripts without a label.

type providerToken struct {
	provider       string
	credentialType string
	pattern        *regexp.Regexp
}

var providerTokens = []providerToken{
	{"GitHub", "token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36})\b`)},
	{"GitHub", "token", regexp.MustCompile(`\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`)},
	{"GitLab", "token", regexp.MustCompile(`\b(glpat-[A-Za-z0-9_-]{20,64})(?:[^A-Za-z0-9_-]|$)`)},
	{"npm", "token", regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`)},
	{"Slack", "token", regexp.MustCompile(`\b(xox[baprs]-[0-9]{6,14}-[0-9]{6,14}(?:-[0-9]{6,14})?-[A-Za-z0-9]{24,34})\b`)},
	{"Stripe", "secret_key", regexp.MustCompile(`\b([sr]k_live_[A-Za-z0-9]{24,99})\b`)},
}

// azureStorageKeyPattern matches the account name and key of an Azure Storage
// connection string. The key is 64 random bytes in base64.
var azureStorageKeyPattern = regexp.MustCompile(`(?i)AccountName=([a-z0-9]{3,24});\s*AccountKey=([A-Za-z0-9+/]{86}==)`)

// azureEmulatorKey is the publicly documented key of the local storage
// emulator (Azurite, "devstoreaccount1"); it grants access to nothing.
const azureEmulatorKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

func harvestProviderTokens(text string, add func(Candidate)) {
	seen := make(map[string]struct{})
	for _, kind := range providerTokens {
		for _, match := range kind.pattern.FindAllStringSubmatch(text, -1) {
			token := match[1]
			if _, ok := seen[token]; ok || !randomTokenBody(token) {
				continue
			}
			seen[token] = struct{}{}
			add(Candidate{Verification: Confirmed, CredentialType: kind.credentialType, Value: token, ValidationBasis: "recognised " + kind.provider + " token format"})
		}
	}
	for _, match := range azureStorageKeyPattern.FindAllStringSubmatch(text, -1) {
		account, key := match[1], match[2]
		if _, ok := seen[key]; ok || key == azureEmulatorKey || strings.EqualFold(account, "devstoreaccount1") {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(decoded) != 64 || !randomTokenBody(key) {
			continue
		}
		seen[key] = struct{}{}
		add(Candidate{Verification: Confirmed, CredentialType: "access_key", Identity: account, Value: key, ValidationBasis: "Azure Storage account key"})
	}
}

// randomTokenBody rejects documentation placeholders such as
// "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx": the part after the prefix of a
// real token is random and uses many distinct characters.
func randomTokenBody(token string) bool {
	body := token
	if index := strings.IndexAny(token, "_-"); index >= 0 && index < len(token)-1 {
		body = token[index+1:]
	}
	distinct := make(map[rune]struct{})
	for _, character := range body {
		distinct[character] = struct{}{}
	}
	return len(distinct) >= 8 && len(distinct)*4 >= len([]rune(body))
}

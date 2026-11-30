package credentialanalysis

import "strings"

// MobaXterm.ini (portable or %APPDATA%\MobaXterm) keeps saved passwords in
// two sections:
//
//	[Passwords]   <user>@<host>=<ciphertext>   (optionally "<proto>:<user>@<host>")
//	[Credentials] <name>=<user>:<ciphertext>
//
// The values are encrypted with the master password, or on older versions
// with the installation's SessionP key. They are reported with the account
// they belong to; the protected-store rule in harvest() marks them encrypted
// review material.

func harvestMobaXtermIni(text string, add func(Candidate)) {
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		var identity, secret string
		switch section {
		case "passwords":
			if _, account, found := strings.Cut(name, ":"); found && strings.Contains(account, "@") {
				name = account
			}
			if !strings.Contains(name, "@") {
				continue
			}
			identity, secret = name, value
		case "credentials":
			user, cipher, found := strings.Cut(value, ":")
			if !found {
				continue
			}
			identity, secret = strings.TrimSpace(user), strings.TrimSpace(cipher)
		default:
			continue
		}
		if identity == "" || len(secret) < 8 {
			continue
		}
		add(Candidate{Verification: Review, CredentialType: "password", Identity: identity, Value: secret})
	}
}

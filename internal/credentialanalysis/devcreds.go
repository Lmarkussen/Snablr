package credentialanalysis

import (
	"encoding/base64"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Credential files written by Unix and developer tools. Each format is
// recognised by its exact file name or by a structure only that tool writes,
// so ordinary text that merely resembles one of them is never parsed as such.

const (
	netrcBasis          = "netrc machine entry"
	pgpassBasis         = "PostgreSQL password file entry"
	gitCredentialsBasis = "git credential store entry"
	npmrcBasis          = "npm registry credential"
	dockerAuthBasis     = "Docker registry credential (base64 decoded)"
	phpConstantsBasis   = "PHP configuration constants"
)

// credentialFileBase returns the lower-case file name of a path that may use
// either separator or name an archive member ("backup.zip!home/.netrc").
func credentialFileBase(filePath string) string {
	filePath = strings.ReplaceAll(filePath, "\\", "/")
	if bang := strings.LastIndex(filePath, "!"); bang >= 0 {
		filePath = filePath[bang+1:]
	}
	return strings.ToLower(path.Base(filePath))
}

// harvestDeveloperCredentialFiles parses the credential files of Unix and
// developer tools identified by their file name.
func harvestDeveloperCredentialFiles(filePath, text string, add func(Candidate)) {
	switch credentialFileBase(filePath) {
	case ".netrc", "_netrc":
		harvestNetrc(text, add)
	case ".pgpass", "pgpass.conf":
		harvestPgpass(text, add)
	case ".git-credentials":
		harvestGitCredentials(text, add)
	case ".npmrc", "npmrc":
		harvestNpmrc(text, add)
	}
}

// harvestNetrc reads "machine HOST login USER password PASS" entries; the
// tokens may be spread over several lines. A macdef body runs to the next
// blank line and is skipped.
func harvestNetrc(text string, add func(Candidate)) {
	var login, password string
	inEntry := false
	flush := func() {
		if inEntry && login != "" && password != "" && !IsPlaceholderIdentity(login) {
			add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: login, Value: password, ValidationBasis: netrcBasis})
		}
		login, password = "", ""
	}
	lines := strings.Split(text, "\n")
	for index := 0; index < len(lines); index++ {
		fields := strings.Fields(lines[index])
		for position := 0; position < len(fields); position++ {
			token := fields[position]
			if strings.HasPrefix(token, "#") {
				break
			}
			next := func() string {
				if position+1 < len(fields) {
					position++
					return fields[position]
				}
				return ""
			}
			switch strings.ToLower(token) {
			case "machine":
				flush()
				inEntry = next() != ""
			case "default":
				flush()
				inEntry = true
			case "login":
				login = next()
			case "password":
				password = next()
			case "account":
				next()
			case "macdef":
				flush()
				inEntry = false
				for index+1 < len(lines) && strings.TrimSpace(lines[index+1]) != "" {
					index++
				}
				position = len(fields)
			}
		}
	}
	flush()
}

// harvestPgpass reads "host:port:database:user:password" lines. A literal
// ":" or "\" inside a field is escaped with a backslash.
func harvestPgpass(text string, add func(Candidate)) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := splitPgpassLine(line)
		if len(fields) != 5 || !pgpassPort(fields[1]) {
			continue
		}
		identity, password := fields[3], fields[4]
		if identity == "" || identity == "*" || password == "" || IsPlaceholderIdentity(identity) {
			continue
		}
		add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: pgpassBasis})
	}
}

func splitPgpassLine(line string) []string {
	var fields []string
	var builder strings.Builder
	for index := 0; index < len(line); index++ {
		switch character := line[index]; {
		case character == '\\' && index+1 < len(line):
			index++
			builder.WriteByte(line[index])
		case character == ':':
			fields = append(fields, builder.String())
			builder.Reset()
		default:
			builder.WriteByte(character)
		}
	}
	return append(fields, builder.String())
}

func pgpassPort(port string) bool {
	if port == "*" {
		return true
	}
	if port == "" || len(port) > 5 {
		return false
	}
	for _, character := range port {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// harvestGitCredentials reads the "https://user:password@host" lines that
// git's credential store writes, one per line, percent-encoded.
func harvestGitCredentials(text string, add func(Candidate)) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parsed, err := url.Parse(line)
		if err != nil || parsed.User == nil || parsed.Host == "" || parsed.Scheme == "" {
			continue
		}
		identity := parsed.User.Username()
		password, ok := parsed.User.Password()
		if !ok || identity == "" || password == "" || IsPlaceholderIdentity(identity) {
			continue
		}
		add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: gitCredentialsBasis})
	}
}

// harvestNpmrc reads npm registry credentials: "_authToken" bearer tokens,
// "_auth" (base64 "user:password") and "_password" (base64) paired with the
// "username" of the same registry scope ("//registry.example/:_password").
func harvestNpmrc(text string, add func(Candidate)) {
	usernames := make(map[string]string)
	passwords := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		equals := strings.Index(line, "=")
		if equals <= 0 {
			continue
		}
		key, value := strings.TrimSpace(line[:equals]), strings.Trim(strings.TrimSpace(line[equals+1:]), `"'`)
		if value == "" {
			continue
		}
		scope, name := "", key
		if colon := strings.LastIndex(key, ":"); colon >= 0 && strings.HasPrefix(key, "//") {
			scope, name = key[:colon], key[colon+1:]
		}
		switch strings.ToLower(name) {
		case "_authtoken":
			add(Candidate{Verification: Confirmed, CredentialType: "token", Value: value, ValidationBasis: npmrcBasis})
		case "_auth":
			if identity, password, ok := decodeBasicPair(value); ok {
				add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: npmrcBasis})
			}
		case "_password":
			if decoded, ok := decodeBase64Text(value); ok {
				passwords[scope] = decoded
			}
		case "username":
			usernames[scope] = value
		}
	}
	for scope, password := range passwords {
		if identity := usernames[scope]; identity != "" && !IsPlaceholderIdentity(identity) {
			add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: npmrcBasis})
		}
	}
}

// harvestDockerAuths reads a Docker client configuration: every entry of the
// top-level "auths" object may carry "auth" (base64 "user:password") and an
// "identitytoken".
func harvestDockerAuths(value any, add func(Candidate)) {
	root, ok := value.(map[string]any)
	if !ok {
		return
	}
	auths, ok := root["auths"].(map[string]any)
	if !ok {
		return
	}
	for _, registry := range sortedKeys(auths) {
		entry, ok := auths[registry].(map[string]any)
		if !ok {
			continue
		}
		if encoded, ok := entry["auth"].(string); ok {
			if identity, password, ok := decodeBasicPair(encoded); ok {
				add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: dockerAuthBasis})
			}
		}
		if token, ok := entry["identitytoken"].(string); ok && strings.TrimSpace(token) != "" {
			add(Candidate{Verification: Confirmed, CredentialType: "token", Value: token, ValidationBasis: "Docker registry identity token"})
		}
	}
}

// decodeBasicPair decodes base64 "user:password" as used by HTTP basic
// authentication, npm "_auth" and Docker "auth".
func decodeBasicPair(encoded string) (string, string, bool) {
	decoded, ok := decodeBase64Text(encoded)
	if !ok {
		return "", "", false
	}
	colon := strings.Index(decoded, ":")
	if colon <= 0 || colon == len(decoded)-1 {
		return "", "", false
	}
	identity, password := decoded[:colon], decoded[colon+1:]
	if IsPlaceholderIdentity(identity) {
		return "", "", false
	}
	return identity, password, true
}

func decodeBase64Text(encoded string) (string, bool) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		decoded, err := encoding.DecodeString(encoded)
		if err != nil {
			continue
		}
		for _, character := range string(decoded) {
			if character < 0x20 || character == 0x7f || character == '�' {
				return "", false
			}
		}
		return string(decoded), true
	}
	return "", false
}

var phpDefinePattern = regexp.MustCompile(`(?i)\bdefine\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\$]|\\.)*)")\s*\)`)

// harvestPHPDefines reads account, password and domain constants defined with
// define('NAME', 'value') (wp-config.php and similar PHP configuration). The
// fields share one scope, so DB_USER pairs with DB_PASSWORD.
func harvestPHPDefines(text string, add func(Candidate)) {
	fields := make(map[string]string)
	for _, match := range phpDefinePattern.FindAllStringSubmatch(text, -1) {
		key := normalizeKey(match[1])
		if ClassifyFieldName(key) == FieldRoleNone {
			continue
		}
		value := match[2]
		if match[3] != "" {
			value = match[3]
		}
		value = strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`).Replace(value)
		if strings.TrimSpace(value) != "" {
			fields[key] = value
		}
	}
	harvestFields(fields, add, phpConstantsBasis)
}

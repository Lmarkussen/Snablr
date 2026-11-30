package credentialanalysis

import (
	"strings"
	"unicode/utf8"
)

// Azure CLI and Azure PowerShell keep sign-in material in JSON files in the
// user profile (~/.azure, %USERPROFILE%\.Azure). On Linux and macOS, and in
// older CLI versions on every platform, these are plaintext:
//
//	accessTokens.json               old CLI: user tokens and service principal secrets
//	msal_token_cache.json           MSAL cache: access, refresh and ID tokens
//	service_principal_entries.json  service principals signed in with a secret
//	AzureRmContext.json             Az PowerShell contexts, may hold a principal secret
//
// Refresh tokens and principal secrets give lasting access and are confirmed.
// Access tokens expire within hours and are kept for review. Each file is
// recognised by its exact name and fully read by this parser; the generic
// JSON reader would only add unpaired fragments of the same values.

const (
	azureRefreshTokenBasis  = "Azure CLI refresh token"
	azurePrincipalBasis     = "Azure service principal secret"
	azureAccessTokenReason  = "short-lived Azure access token (expires within hours)"
	azureMinimumTokenRunes  = 40
	azureMinimumSecretRunes = 8
)

// harvestAzureTokenCache reads a recognised Azure token cache and reports
// whether the file was one.
func harvestAzureTokenCache(filePath string, value any, add func(Candidate)) bool {
	switch credentialFileBase(filePath) {
	case "accesstokens.json":
		harvestAzureAccessTokens(value, add)
	case "msal_token_cache.json":
		harvestMSALTokenCache(value, add)
	case "service_principal_entries.json":
		harvestAzurePrincipalEntries(value, add)
	case "azurermcontext.json":
		harvestAzureRmContext(value, add)
	default:
		return false
	}
	return true
}

func harvestAzureAccessTokens(value any, add func(Candidate)) {
	entries, _ := value.([]any)
	for _, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if principal := jsonString(entry, "servicePrincipalId"); principal != "" {
			addAzurePrincipalSecret(principal, jsonString(entry, "servicePrincipalTenant"), jsonString(entry, "accessToken"), add)
			continue
		}
		user := jsonString(entry, "userId")
		addAzureRefreshToken(user, jsonString(entry, "refreshToken"), add)
		addAzureAccessToken(user, jsonString(entry, "accessToken"), add)
	}
}

func harvestMSALTokenCache(value any, add func(Candidate)) {
	cache, ok := value.(map[string]any)
	if !ok {
		return
	}
	usernames := make(map[string]string)
	for _, item := range jsonSection(cache, "Account") {
		if home, user := jsonString(item, "home_account_id"), jsonString(item, "username"); home != "" && user != "" {
			usernames[home] = user
		}
	}
	identity := func(entry map[string]any) string {
		return usernames[jsonString(entry, "home_account_id")]
	}
	for _, entry := range jsonSection(cache, "RefreshToken") {
		addAzureRefreshToken(identity(entry), jsonString(entry, "secret"), add)
	}
	for _, entry := range jsonSection(cache, "AccessToken") {
		addAzureAccessToken(identity(entry), jsonString(entry, "secret"), add)
	}
}

func harvestAzurePrincipalEntries(value any, add func(Candidate)) {
	entries, _ := value.([]any)
	for _, item := range entries {
		if entry, ok := item.(map[string]any); ok {
			addAzurePrincipalSecret(jsonString(entry, "client_id"), jsonString(entry, "tenant"), jsonString(entry, "client_secret"), add)
		}
	}
}

func harvestAzureRmContext(value any, add func(Candidate)) {
	root, ok := value.(map[string]any)
	if !ok {
		return
	}
	for _, context := range jsonSection(root, "Contexts") {
		account, ok := context["Account"].(map[string]any)
		if !ok || !strings.EqualFold(jsonString(account, "Type"), "ServicePrincipal") {
			continue
		}
		properties, _ := account["ExtendedProperties"].(map[string]any)
		tenant := jsonString(properties, "Tenants")
		if comma := strings.IndexByte(tenant, ','); comma >= 0 {
			tenant = tenant[:comma]
		}
		addAzurePrincipalSecret(jsonString(account, "Id"), tenant, jsonString(properties, "ServicePrincipalSecret"), add)
	}
}

func addAzurePrincipalSecret(principal, tenant, secret string, add func(Candidate)) {
	if principal == "" || utf8.RuneCountInString(secret) < azureMinimumSecretRunes {
		return
	}
	add(Candidate{Verification: Confirmed, CredentialType: "client_secret", Identity: principal, Domain: tenant, Value: secret, ValidationBasis: azurePrincipalBasis})
}

func addAzureRefreshToken(user, token string, add func(Candidate)) {
	if utf8.RuneCountInString(token) < azureMinimumTokenRunes {
		return
	}
	add(Candidate{Verification: Confirmed, CredentialType: "token", Identity: user, Value: token, ValidationBasis: azureRefreshTokenBasis})
}

func addAzureAccessToken(user, token string, add func(Candidate)) {
	if utf8.RuneCountInString(token) < azureMinimumTokenRunes {
		return
	}
	add(Candidate{Verification: Review, CredentialType: "token", Identity: user, Value: token, ReviewReasons: []string{azureAccessTokenReason}})
}

// jsonSection returns the object-valued members of a JSON object member, as
// in MSAL's {"RefreshToken": {"<key>": {...}}} layout.
func jsonSection(object map[string]any, key string) []map[string]any {
	members, _ := object[key].(map[string]any)
	out := make([]map[string]any, 0, len(members))
	for _, key := range sortedKeys(members) {
		if member, ok := members[key].(map[string]any); ok {
			out = append(out, member)
		}
	}
	return out
}

func jsonString(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return strings.TrimSpace(value)
}

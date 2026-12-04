package sharepoint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SharePoint Online is reached with Microsoft Entra ID (Azure AD) access
// tokens instead of NTLM or Kerberos.

// OfficeClientID is the public client SharePoint Online tokens are requested
// for: Microsoft Office, which Entra ID pre-authorizes for SharePoint and
// Microsoft Graph, so no application has to be registered in the tenant.
const OfficeClientID = "d3590ed6-52b3-4102-aeff-aad2292ab01c"

// GraphResource is Microsoft Graph, used to find the sites of the account's
// teams.
const GraphResource = "https://graph.microsoft.com"

// LoginURL is the Entra ID sign-in endpoint; tests replace it.
var LoginURL = "https://login.microsoftonline.com"

// onlineSuffixes are the SharePoint Online host suffixes of the public and
// national clouds.
var onlineSuffixes = []string{".sharepoint.com", ".sharepoint.us", ".sharepoint-mil.us", ".sharepoint.cn", ".sharepoint.de"}

// IsOnline reports whether a site URL or origin is SharePoint Online.
func IsOnline(site string) bool {
	u, err := url.Parse(strings.TrimSpace(site))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, suffix := range onlineSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// OnlineTenant returns the tenant part of a SharePoint Online host:
// "contoso" for contoso.sharepoint.com and contoso-my.sharepoint.com.
func OnlineTenant(site string) string {
	u, err := url.Parse(strings.TrimSpace(site))
	if err != nil || !IsOnline(site) {
		return ""
	}
	name := strings.ToLower(strings.SplitN(u.Hostname(), ".", 2)[0])
	return strings.TrimSuffix(name, "-my")
}

// TokenSource returns access tokens for a resource such as
// "https://contoso.sharepoint.com".
type TokenSource interface {
	Token(ctx context.Context, resource string) (string, error)
}

// ParseToken reads a token given on the command line: an access token (a
// JWT, used as it is and only for its own audience) or a refresh token (used
// to request access tokens for every resource the scan needs).
func ParseToken(value string) (TokenSource, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("empty token")
	}
	if claims, ok := jwtClaims(value); ok {
		aud, _ := claims["aud"].(string)
		if aud == "" {
			return nil, errors.New("access token has no audience")
		}
		var expiry time.Time
		if exp, ok := claims["exp"].(float64); ok {
			expiry = time.Unix(int64(exp), 0)
		}
		return &staticToken{token: value, audience: strings.TrimRight(aud, "/"), expiry: expiry}, nil
	}
	tenant := "organizations"
	return NewRefreshTokenSource(tenant, OfficeClientID, value), nil
}

// TokenIdentity returns the signed-in account of an access token, for the
// log and the scan's identity.
func TokenIdentity(token string) string {
	claims, ok := jwtClaims(token)
	if !ok {
		return ""
	}
	for _, key := range []string{"upn", "unique_name", "preferred_username", "app_displayname"} {
		if value, _ := claims[key].(string); value != "" {
			return value
		}
	}
	return ""
}

func jwtClaims(token string) (map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, false
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return nil, false
	}
	return claims, true
}

// staticToken is an access token given as it is: it cannot be renewed and
// only reaches its own audience.
type staticToken struct {
	token    string
	audience string
	expiry   time.Time
}

func (s *staticToken) Token(_ context.Context, resource string) (string, error) {
	if !sameResource(s.audience, resource) {
		return "", fmt.Errorf("the access token is for %s, not %s; pass a refresh token or use --sharepoint-device-code", s.audience, resource)
	}
	if !s.expiry.IsZero() && time.Now().After(s.expiry) {
		return "", fmt.Errorf("the access token for %s expired at %s", s.audience, s.expiry.Format(time.RFC3339))
	}
	return s.token, nil
}

func sameResource(a, b string) bool {
	a, b = strings.TrimRight(strings.ToLower(a), "/"), strings.TrimRight(strings.ToLower(b), "/")
	if a == b {
		return true
	}
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Host != "" && ua.Host == ub.Host
}

// RefreshTokens turns a refresh token into access tokens for each resource
// and renews them before they expire, so a scan can run for hours.
type RefreshTokens struct {
	mu       sync.Mutex
	tenant   string
	clientID string
	refresh  string
	cache    map[string]cachedToken
	http     *http.Client
}

type cachedToken struct {
	token  string
	expiry time.Time
}

// NewRefreshTokenSource returns a token source for a refresh token issued to
// clientID in tenant ("organizations" when it is not known).
func NewRefreshTokenSource(tenant, clientID, refresh string) *RefreshTokens {
	return &RefreshTokens{tenant: tenant, clientID: clientID, refresh: refresh, cache: map[string]cachedToken{}, http: &http.Client{Timeout: 60 * time.Second}}
}

// Token returns an access token for resource.
func (r *RefreshTokens) Token(ctx context.Context, resource string) (string, error) {
	resource = strings.TrimRight(strings.TrimSpace(resource), "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	if cached, ok := r.cache[strings.ToLower(resource)]; ok && time.Until(cached.expiry) > 5*time.Minute {
		return cached.token, nil
	}
	form := url.Values{"client_id": {r.clientID}, "grant_type": {"refresh_token"}, "refresh_token": {r.refresh}, "scope": {resource + "/.default offline_access"}}
	answer, err := r.post(ctx, "/oauth2/v2.0/token", form)
	if err != nil {
		return "", fmt.Errorf("token for %s: %w", resource, err)
	}
	r.store(resource, answer)
	return answer.AccessToken, nil
}

type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func (r *RefreshTokens) store(resource string, answer tokenAnswer) {
	if answer.RefreshToken != "" {
		r.refresh = answer.RefreshToken
	}
	if claims, ok := jwtClaims(answer.AccessToken); ok && r.tenant == "organizations" {
		if tid, _ := claims["tid"].(string); tid != "" {
			r.tenant = tid
		}
	}
	lifetime := time.Duration(answer.ExpiresIn) * time.Second
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	r.cache[strings.ToLower(resource)] = cachedToken{token: answer.AccessToken, expiry: time.Now().Add(lifetime)}
}

func (r *RefreshTokens) post(ctx context.Context, path string, form url.Values) (tokenAnswer, error) {
	var answer tokenAnswer
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, LoginURL+"/"+url.PathEscape(r.tenant)+path, strings.NewReader(form.Encode()))
	if err != nil {
		return answer, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := r.http.Do(req)
	if err != nil {
		return answer, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		return answer, fmt.Errorf("sign-in answer (HTTP %d): %w", resp.StatusCode, err)
	}
	if answer.AccessToken == "" {
		return answer, fmt.Errorf("%s: %s", valueOrText(answer.Error, resp.Status), firstLine(answer.Description))
	}
	return answer, nil
}

// DeviceCodeSignIn signs in with a device code: show is given the message
// that tells the operator where to enter which code, and the call returns
// once the operator has signed in (with MFA, where the tenant asks for it).
// tenant is a tenant name or ID, or "organizations".
func DeviceCodeSignIn(ctx context.Context, tenant string, show func(message string)) (*RefreshTokens, error) {
	if strings.TrimSpace(tenant) == "" {
		tenant = "organizations"
	}
	r := NewRefreshTokenSource(tenant, OfficeClientID, "")
	var start struct {
		DeviceCode string `json:"device_code"`
		Message    string `json:"message"`
		ExpiresIn  int    `json:"expires_in"`
		Interval   int    `json:"interval"`
		Error      string `json:"error"`
		Desc       string `json:"error_description"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, LoginURL+"/"+url.PathEscape(tenant)+"/oauth2/v2.0/devicecode",
		strings.NewReader(url.Values{"client_id": {OfficeClientID}, "scope": {GraphResource + "/.default offline_access"}}.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device code sign-in: %w", err)
	}
	err = json.NewDecoder(resp.Body).Decode(&start)
	resp.Body.Close()
	if err != nil || start.DeviceCode == "" {
		return nil, fmt.Errorf("device code sign-in: %s %s", valueOrText(start.Error, resp.Status), firstLine(start.Desc))
	}
	show(start.Message)
	interval := time.Duration(max(start.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(max(start.ExpiresIn, 60)) * time.Second)
	form := url.Values{"client_id": {OfficeClientID}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {start.DeviceCode}}
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		answer, err := r.post(ctx, "/oauth2/v2.0/token", form)
		if err == nil {
			r.mu.Lock()
			r.store(GraphResource, answer)
			r.mu.Unlock()
			return r, nil
		}
		switch answer.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "":
			// A network error: keep waiting for the operator.
			continue
		}
		return nil, fmt.Errorf("device code sign-in: %w", err)
	}
	return nil, errors.New("device code sign-in: the code expired before anyone signed in")
}

// bearerTransport adds an access token for resource to every request.
type bearerTransport struct {
	base     http.RoundTripper
	tokens   TokenSource
	resource string
}

func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.tokens.Token(req.Context(), t.resource)
	if err != nil {
		return nil, fmt.Errorf("sharepoint online: %w", err)
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(req)
}

func valueOrText(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func firstLine(text string) string {
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		text = text[:i]
	}
	return strings.TrimSpace(text)
}

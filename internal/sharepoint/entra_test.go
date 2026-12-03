package sharepoint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"snablr/internal/smb"
)

func fakeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + "." + enc([]byte("sig"))
}

func TestIsOnlineAndTenant(t *testing.T) {
	cases := map[string]string{
		"https://contoso.sharepoint.com/sites/hr": "contoso",
		"https://Contoso-my.sharepoint.com/":      "contoso",
		"https://agency.sharepoint.us/sites/x":    "agency",
		"http://intranet/sites/hr":                "",
		"https://sharepoint.com.corp.example/":    "",
	}
	for site, want := range cases {
		if got := OnlineTenant(site); got != want {
			t.Errorf("OnlineTenant(%s) = %q, want %q", site, got, want)
		}
		if IsOnline(site) != (want != "") {
			t.Errorf("IsOnline(%s) = %v", site, IsOnline(site))
		}
	}
}

func TestParseTokenAccessToken(t *testing.T) {
	token := fakeJWT(t, map[string]any{"aud": "https://contoso.sharepoint.com", "exp": time.Now().Add(time.Hour).Unix(), "upn": "user@contoso.example"})
	source, err := ParseToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Token(context.Background(), "https://contoso.sharepoint.com"); err != nil || got != token {
		t.Fatalf("Token = %q, %v", got, err)
	}
	if _, err := source.Token(context.Background(), GraphResource); err == nil {
		t.Fatal("an access token was used for another audience")
	}
	if got := TokenIdentity(token); got != "user@contoso.example" {
		t.Fatalf("TokenIdentity = %q", got)
	}
	expired := fakeJWT(t, map[string]any{"aud": "https://contoso.sharepoint.com", "exp": time.Now().Add(-time.Minute).Unix()})
	source, _ = ParseToken(expired)
	if _, err := source.Token(context.Background(), "https://contoso.sharepoint.com"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired token: %v", err)
	}
	if _, err := ParseToken(fakeJWT(t, map[string]any{"upn": "x"})); err == nil {
		t.Fatal("an access token without an audience was accepted")
	}
	if _, ok := mustParse(t, "0.AAAA-refresh").(*RefreshTokens); !ok {
		t.Fatal("a refresh token did not give a refresh token source")
	}
}

func mustParse(t *testing.T, value string) TokenSource {
	t.Helper()
	source, err := ParseToken(value)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestRefreshTokensRotateAndCache(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		calls = append(calls, r.URL.Path+" "+r.Form.Get("refresh_token")+" "+r.Form.Get("scope"))
		n := len(calls)
		mu.Unlock()
		access := fakeJWT(t, map[string]any{"aud": "x", "tid": "tenant-id", "n": n})
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "refresh_token": "rt" + string(rune('0'+n)), "expires_in": 3600})
	}))
	defer server.Close()
	old := LoginURL
	LoginURL = server.URL
	defer func() { LoginURL = old }()

	source := NewRefreshTokenSource("organizations", OfficeClientID, "rt0")
	first, err := source.Token(context.Background(), "https://contoso.sharepoint.com/")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := source.Token(context.Background(), "https://contoso.sharepoint.com")
	if again != first {
		t.Fatal("a cached access token was requested again")
	}
	if _, err := source.Token(context.Background(), GraphResource); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/organizations/oauth2/v2.0/token rt0 https://contoso.sharepoint.com/.default offline_access",
		"/tenant-id/oauth2/v2.0/token rt1 https://graph.microsoft.com/.default offline_access",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestRefreshTokensError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"AADSTS70008: expired.\r\nTrace ID: 1"}`))
	}))
	defer server.Close()
	old := LoginURL
	LoginURL = server.URL
	defer func() { LoginURL = old }()
	_, err := NewRefreshTokenSource("organizations", OfficeClientID, "rt").Token(context.Background(), GraphResource)
	if err == nil || !strings.Contains(err.Error(), "invalid_grant: AADSTS70008: expired.") || strings.Contains(err.Error(), "Trace") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceCodeSignIn(t *testing.T) {
	polls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/contoso.onmicrosoft.com/oauth2/v2.0/devicecode":
			if r.Form.Get("client_id") != OfficeClientID {
				t.Errorf("client_id = %s", r.Form.Get("client_id"))
			}
			_, _ = w.Write([]byte(`{"device_code":"dc","message":"go to the page and enter ABC","expires_in":60,"interval":1}`))
		case "/contoso.onmicrosoft.com/oauth2/v2.0/token":
			polls++
			if polls == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fakeJWT(t, map[string]any{"aud": GraphResource}), "refresh_token": "rt", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := LoginURL
	LoginURL = server.URL
	defer func() { LoginURL = old }()

	var shown string
	source, err := DeviceCodeSignIn(context.Background(), "contoso.onmicrosoft.com", func(m string) { shown = m })
	if err != nil {
		t.Fatal(err)
	}
	if shown != "go to the page and enter ABC" || polls != 2 {
		t.Fatalf("shown %q after %d polls", shown, polls)
	}
	// The Graph token the sign-in returned is cached.
	if _, err := source.Token(context.Background(), GraphResource); err != nil || polls != 2 {
		t.Fatalf("Graph token: %v (%d polls)", err, polls)
	}
}

type tokenFunc func(ctx context.Context, resource string) (string, error)

func (f tokenFunc) Token(ctx context.Context, resource string) (string, error) {
	return f(ctx, resource)
}

func TestClientSendsBearerToken(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
	}))
	defer server.Close()
	var resources []string
	tokens := tokenFunc(func(_ context.Context, resource string) (string, error) {
		resources = append(resources, resource)
		return "access", nil
	})
	client := NewClient(Options{Sites: []string{server.URL}, Tokens: tokens})
	// Credentials given alongside a token are not used.
	if err := client.ConnectWithAuth(server.URL, smb.Auth{Mode: smb.AuthModePassword, Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "Bearer access" || resources[0] != strings.ToLower(server.URL) {
		t.Fatalf("Authorization %v for %v", got, resources)
	}
}

func TestOnlineFileURL(t *testing.T) {
	origin := "https://contoso.sharepoint.com"
	cases := map[string]string{
		"Shared Documents/Rutiner/vpn oppsett.txt":          "/sites/hr/_api/web/GetFileByServerRelativePath(decodedurl='%2Fsites%2Fhr%2FShared%20Documents%2FRutiner%2Fvpn%20oppsett.txt')/$value",
		"_vti_history/512/Shared Documents/o'brien.txt":     "/sites/hr/_api/web/GetFileByServerRelativePath(decodedurl='%2Fsites%2Fhr%2FShared%20Documents%2Fo%27%27brien.txt')/versions(512)/$value",
		"_vti_history/notanumber/Shared Documents/file.txt": "/sites/hr/_api/web/GetFileByServerRelativePath(decodedurl='%2Fsites%2Fhr%2F_vti_history%2Fnotanumber%2FShared%20Documents%2Ffile.txt')/$value",
	}
	for rel, want := range cases {
		if got := onlineFileURL(origin, "/sites/hr/", rel); got != origin+want {
			t.Errorf("onlineFileURL(%s)\n got %s\nwant %s", rel, got, origin+want)
		}
	}
}

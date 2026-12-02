package sharepoint

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"

	ntlmssp "github.com/Azure/go-ntlmssp"
)

// ntlmCredentials authenticate HTTP requests with NTLM. Either password or
// ntHash is used; ntHash wins when both are set.
type ntlmCredentials struct {
	domain      string
	user        string
	password    string
	ntHash      []byte
	workstation string
}

// ntlmTransport performs the NTLM handshake on a 401 that offers NTLM or
// Negotiate. IIS authenticates the TCP connection, so the transport must
// keep the handshake on one connection: the client limits itself to one
// connection per host. Only bodiless requests (GET, HEAD) are sent.
type ntlmTransport struct {
	base  http.RoundTripper
	creds ntlmCredentials
}

func (t *ntlmTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Body != http.NoBody {
		return nil, fmt.Errorf("sharepoint: NTLM transport sends only requests without a body")
	}
	// The connection may already be authenticated from earlier requests.
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	scheme := offeredScheme(resp.Header)
	if scheme == "" {
		return resp, nil
	}
	drain(resp)

	negotiate, err := ntlmssp.NewNegotiateMessage(t.creds.domain, t.creds.workstation)
	if err != nil {
		return nil, fmt.Errorf("sharepoint: NTLM negotiate: %w", err)
	}
	resp, err = t.base.RoundTrip(withAuthorization(req, scheme, negotiate))
	if err != nil {
		return nil, err
	}
	challenge, ok := challengeFrom(resp.Header, scheme)
	if resp.StatusCode != http.StatusUnauthorized || !ok {
		return resp, nil
	}
	drain(resp)

	user := t.creds.user
	if t.creds.domain != "" {
		user = t.creds.domain + `\` + t.creds.user
	}
	secret, opts := t.creds.password, &ntlmssp.AuthenticateMessageOptions{WorkstationName: t.creds.workstation}
	if len(t.creds.ntHash) > 0 {
		secret, opts.PasswordHashed = hex.EncodeToString(t.creds.ntHash), true
	}
	authenticate, err := ntlmssp.NewAuthenticateMessage(challenge, user, secret, opts)
	if err != nil {
		return nil, fmt.Errorf("sharepoint: NTLM authenticate: %w", err)
	}
	return t.base.RoundTrip(withAuthorization(req, scheme, authenticate))
}

// offeredScheme returns "NTLM" or "Negotiate" when the server offers NTLM
// authentication (Negotiate falls back to NTLM for an NTLM token).
func offeredScheme(h http.Header) string {
	var negotiate bool
	for _, value := range h.Values("WWW-Authenticate") {
		scheme := strings.ToLower(strings.TrimSpace(strings.SplitN(value, " ", 2)[0]))
		switch scheme {
		case "ntlm":
			return "NTLM"
		case "negotiate":
			negotiate = true
		}
	}
	if negotiate {
		return "Negotiate"
	}
	return ""
}

func challengeFrom(h http.Header, scheme string) ([]byte, bool) {
	prefix := strings.ToLower(scheme) + " "
	for _, value := range h.Values("WWW-Authenticate") {
		if strings.HasPrefix(strings.ToLower(value), prefix) {
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value[len(prefix):]))
			if err == nil && len(data) > 0 {
				return data, true
			}
		}
	}
	return nil, false
}

func withAuthorization(req *http.Request, scheme string, token []byte) *http.Request {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(token))
	return clone
}

// drain discards a response body so its connection can carry the next
// handshake step.
func drain(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

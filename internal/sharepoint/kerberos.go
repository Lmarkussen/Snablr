package sharepoint

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"snablr/internal/smbkerberos"
)

// kerberosTransport answers a 401 that offers Negotiate with a Kerberos
// AP-REQ for HTTP/<host> from a FILE ccache. Each request authenticates on
// its own, so the transport needs no connection affinity.
type kerberosTransport struct {
	base   http.RoundTripper
	client *client.Client
	// spn overrides the HTTP/<host> service principal.
	spn string
}

// newKerberosTransport loads the ccache (or KRB5CCNAME) and krb5.conf.
func newKerberosTransport(base http.RoundTripper, ccachePath, spn string) (*kerberosTransport, error) {
	path, err := smbkerberos.ResolveCCache(ccachePath)
	if err != nil {
		return nil, err
	}
	if err := smbkerberos.ValidateCCache(path); err != nil {
		return nil, err
	}
	cfg, err := config.Load(smbkerberos.ResolveConfig())
	if err != nil {
		return nil, fmt.Errorf("load kerberos configuration: %w", err)
	}
	ccache, err := credentials.LoadCCache(path)
	if err != nil {
		return nil, fmt.Errorf("load kerberos ccache: %w", err)
	}
	cl, err := client.NewFromCCache(ccache, cfg, client.DisablePAFXFAST(true))
	if err != nil {
		return nil, fmt.Errorf("kerberos client: %w", err)
	}
	return &kerberosTransport{base: base, client: cl, spn: strings.TrimSpace(spn)}, nil
}

func (t *kerberosTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Body != http.NoBody {
		return nil, fmt.Errorf("sharepoint: Kerberos transport sends only requests without a body")
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !offersNegotiate(resp.Header) {
		return resp, err
	}
	drain(resp)
	clone := req.Clone(req.Context())
	if err := spnego.SetSPNEGOHeader(t.client, clone, t.servicePrincipal(req)); err != nil {
		return nil, fmt.Errorf("sharepoint: Kerberos ticket for %s: %w", t.servicePrincipal(req), err)
	}
	return t.base.RoundTrip(clone)
}

func (t *kerberosTransport) servicePrincipal(req *http.Request) string {
	if t.spn != "" {
		return t.spn
	}
	host := req.URL.Hostname()
	if h, _, err := net.SplitHostPort(req.Host); err == nil && h != "" {
		host = h
	} else if req.Host != "" {
		host = req.Host
	}
	return "HTTP/" + strings.ToLower(host)
}

func offersNegotiate(h http.Header) bool {
	for _, value := range h.Values("WWW-Authenticate") {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(value, " ", 2)[0]), "negotiate") {
			return true
		}
	}
	return false
}

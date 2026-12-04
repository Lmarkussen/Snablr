package sharepoint

import (
	"net/http"
	"strings"
	"testing"

	"snablr/internal/smb"
)

func TestKerberosServicePrincipalAndOffer(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://Intranet.Corp.Example:8080/_api/web", nil)
	if got := (&kerberosTransport{}).servicePrincipal(req); got != "HTTP/intranet.corp.example" {
		t.Fatalf("SPN = %q", got)
	}
	if got := (&kerberosTransport{spn: "HTTP/sp-farm.corp.example"}).servicePrincipal(req); got != "HTTP/sp-farm.corp.example" {
		t.Fatalf("SPN override = %q", got)
	}
	h := http.Header{}
	h.Add("WWW-Authenticate", "NTLM")
	if offersNegotiate(h) {
		t.Fatal("NTLM-only server offers Negotiate")
	}
	h.Add("WWW-Authenticate", "Negotiate")
	if !offersNegotiate(h) {
		t.Fatal("Negotiate not detected")
	}
}

func TestKerberosNeedsHostName(t *testing.T) {
	c := NewClient(Options{Sites: []string{"http://192.0.2.10"}})
	err := c.ConnectWithAuth("http://192.0.2.10", smb.NewKerberosAuth("u", "corp", "/nonexistent", ""))
	if err == nil || !strings.Contains(err.Error(), "host name") {
		t.Fatalf("Kerberos to an IP address: %v", err)
	}
}

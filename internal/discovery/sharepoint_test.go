package discovery

import (
	"strings"
	"testing"
)

func TestDNSRecordHost(t *testing.T) {
	cases := map[[2]string]string{
		{"DC=portal,DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", "portal"}: "portal.corp.example",
		{"DC=SP-Web01,DC=Corp.Example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", ""}:           "sp-web01.corp.example",
		{"DC=@,DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", "@"}:                 "",
		{"DC=_ldap._tcp,DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", ""}:         "",
		{"DC=portal,DC=_msdcs.corp.example,CN=MicrosoftDNS,DC=ForestDnsZones,DC=corp,DC=example", ""}:      "",
		{"DC=portal,DC=10.in-addr.arpa,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", ""}:          "",
		{"DC=sp.corp.example,DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example", ""}:    "sp.corp.example",
	}
	for in, want := range cases {
		if got := dnsRecordHost(in[0], in[1]); got != want {
			t.Errorf("dnsRecordHost(%q,%q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestHTTPSPNHostAndCandidates(t *testing.T) {
	for spn, want := range map[string]string{
		"HTTP/Portal.corp.example": "portal.corp.example",
		"http/sp01:8080":              "sp01:8080",
		"HTTP/portal/corp.example":    "portal",
		"CIFS/fileserver":             "",
		"HTTP/":                       "",
	} {
		if got := httpSPNHost(spn); got != want {
			t.Errorf("httpSPNHost(%q) = %q, want %q", spn, got, want)
		}
	}
	set := newCandidateSet()
	set.add("Portal.corp.example.", "dns")
	set.add("portal.corp.example", "spn")
	set.add("sp01", "computer")
	set.add(" ", "dns")
	var got []string
	for _, c := range set.list() {
		got = append(got, c.Host+"="+strings.Join(c.Sources, "+"))
	}
	if strings.Join(got, ",") != "portal.corp.example=dns+spn,sp01=computer" {
		t.Fatalf("candidates = %v", got)
	}
}

func TestSharePointLikeName(t *testing.T) {
	for _, name := range []string{"intranett", "SharePoint01", "sp", "sp-web01", "spwfe2", "mysite", "my", "portal-test", "samhandlingsrom", "teams", "ekstranett"} {
		if !sharePointLikeName(name) {
			t.Errorf("%q not recognised", name)
		}
	}
	for _, name := range []string{"spare01", "sql", "web", "dc-ac", "mysql", "spool", "myhost"} {
		if sharePointLikeName(name) {
			t.Errorf("%q recognised as SharePoint-like", name)
		}
	}
}

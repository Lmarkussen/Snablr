package discovery

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// SharePointCandidate is a host name that may serve SharePoint, with where
// in Active Directory it was found.
type SharePointCandidate struct {
	Host    string
	Sources []string
}

// SharePointDiscovery is the result of the directory part of SharePoint
// discovery: candidate host names and the domain controller that answers
// DNS for them.
type SharePointDiscovery struct {
	Candidates []SharePointCandidate
	// DNSNames are all host names in the AD-integrated DNS zones, also those
	// without a SharePoint-like name: an alias of a confirmed SharePoint
	// server is found by its address.
	DNSNames         []string
	DomainController string
	DomainName       string
}

// sharePointLikeName reports DNS record names organisations commonly give
// SharePoint web applications.
func sharePointLikeName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, part := range []string{"sharepoint", "intranet", "portal", "mysite", "samhandling", "extranet", "ekstranett"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	switch name {
	case "sp", "team", "my", "mysites", "docs", "projects":
		return true
	}
	for _, prefix := range []string{"sp-", "sp0", "sp1", "sp2", "spweb", "spapp", "spwfe", "spfarm", "teams", "collab", "wiki", "dokument", "prosjekt"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// DiscoverSharePointHosts reads Active Directory for host names that may
// serve SharePoint: AD-integrated DNS records with SharePoint-like names,
// HTTP service principal names, and computers whose name or description
// mentions SharePoint. Every candidate still has to be confirmed over HTTP.
func DiscoverSharePointHosts(ctx context.Context, opts LDAPOptions, logger Logger) (SharePointDiscovery, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = defaultLDAPTimeout
	}
	if opts.PageSize == 0 {
		opts.PageSize = defaultPageSize
	}
	domainContext, err := DetectDomainContext(ctx, opts, logger)
	if err != nil {
		return SharePointDiscovery{}, err
	}
	if domainContext.DomainController == "" {
		return SharePointDiscovery{}, fmt.Errorf("unable to determine a domain controller for sharepoint discovery")
	}
	session, err := connectLDAPSession(opts, &domainContext, logger)
	if err != nil {
		return SharePointDiscovery{}, err
	}
	defer session.Conn.Close()
	rootDSE := session.RootDSE
	if rootDSE.DefaultNamingContext == "" && rootDSE.RootNamingContext == "" {
		if rootDSE, err = queryRootDSE(session.Conn); err != nil {
			return SharePointDiscovery{}, err
		}
	}
	baseDN := firstNonEmptyString(domainContext.BaseDN, rootDSE.DefaultNamingContext, rootDSE.RootNamingContext)
	if baseDN == "" {
		return SharePointDiscovery{}, fmt.Errorf("sharepoint discovery: rootDSE did not return a naming context")
	}
	forestDN := firstNonEmptyString(rootDSE.RootNamingContext, baseDN)

	found := newCandidateSet()
	dnsNames := newCandidateSet()
	// AD-integrated DNS zones: the application partitions and the legacy
	// System container. Ordinary users can list the records of a zone but
	// often cannot read their attributes (records an administrator created
	// by hand), so a filter on the name finds nothing: each zone's records
	// are listed without a filter and their names matched here.
	for _, container := range []string{"CN=MicrosoftDNS,DC=DomainDnsZones," + baseDN, "CN=MicrosoftDNS,DC=ForestDnsZones," + forestDN, "CN=MicrosoftDNS,CN=System," + baseDN} {
		zones, err := searchPagedScope(session.Conn, container, ldap.ScopeSingleLevel, "(objectClass=dnsZone)", []string{"1.1"}, opts.PageSize)
		if err != nil {
			if logger != nil {
				logger.Debugf("sharepoint discovery: DNS zones under %s unavailable: %v", container, err)
			}
			continue
		}
		for _, zone := range zones {
			records, err := searchPagedScope(session.Conn, zone.DN, ldap.ScopeSingleLevel, "(objectClass=*)", []string{"1.1"}, opts.PageSize)
			if err != nil {
				if logger != nil {
					logger.Debugf("sharepoint discovery: DNS records of %s unavailable: %v", zone.DN, err)
				}
				continue
			}
			for _, entry := range records {
				host := dnsRecordHost(entry.DN, "")
				if host == "" {
					continue
				}
				dnsNames.add(host, "dns")
				if sharePointLikeName(strings.SplitN(host, ".", 2)[0]) {
					found.add(host, "dns")
				}
			}
		}
	}
	// HTTP service principal names (Kerberos-enabled web applications).
	if entries, err := searchPaged(session.Conn, baseDN, "(servicePrincipalName=HTTP/*)", []string{"servicePrincipalName"}, opts.PageSize); err == nil {
		for _, entry := range entries {
			for _, spn := range entry.GetAttributeValues("servicePrincipalName") {
				if host := httpSPNHost(spn); host != "" {
					found.add(host, "spn")
				}
			}
		}
	} else if logger != nil {
		logger.Debugf("sharepoint discovery: SPN search failed: %v", err)
	}
	// Computers named or described as SharePoint servers.
	if entries, err := searchPaged(session.Conn, baseDN, "(&(objectCategory=computer)(|(name=*sharepoint*)(description=*sharepoint*)(name=sp-*)(name=sp0*)(name=spweb*)(name=spapp*)(name=spwfe*)))", []string{"dNSHostName", "name"}, opts.PageSize); err == nil {
		for _, entry := range entries {
			if host := firstNonEmptyString(entry.GetAttributeValue("dNSHostName"), entry.GetAttributeValue("name")); host != "" {
				found.add(host, "computer")
			}
		}
	} else if logger != nil {
		logger.Debugf("sharepoint discovery: computer search failed: %v", err)
	}

	result := SharePointDiscovery{Candidates: found.list(), DNSNames: append([]string(nil), dnsNames.order...), DomainController: domainContext.DomainController, DomainName: domainContext.DomainName}
	if logger != nil {
		logger.Infof("sharepoint discovery: %d candidate host(s) in Active Directory", len(result.Candidates))
	}
	return result, nil
}

func searchPaged(conn *ldap.Conn, baseDN, filter string, attributes []string, pageSize uint32) ([]*ldap.Entry, error) {
	return searchPagedScope(conn, baseDN, ldap.ScopeWholeSubtree, filter, attributes, pageSize)
}

func searchPagedScope(conn *ldap.Conn, baseDN string, scope int, filter string, attributes []string, pageSize uint32) ([]*ldap.Entry, error) {
	request := ldap.NewSearchRequest(baseDN, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attributes, nil)
	result, err := conn.SearchWithPaging(request, pageSize)
	if err != nil {
		return nil, err
	}
	return result.Entries, nil
}

// dnsRecordHost turns a dnsNode into a host name: the record name plus its
// zone, taken from the DN (DC=<record>,DC=<zone>,CN=MicrosoftDNS,...).
// Service records, the zone apex and the _msdcs and trust anchor zones are
// skipped.
func dnsRecordHost(dn, name string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 || len(parsed.RDNs[1].Attributes) == 0 {
		return ""
	}
	zone := strings.ToLower(strings.TrimSpace(parsed.RDNs[1].Attributes[0].Value))
	name = strings.ToLower(strings.TrimSpace(firstNonEmptyString(name, parsed.RDNs[0].Attributes[0].Value)))
	if zone == "" || name == "" || name == "@" || strings.HasPrefix(name, "_") || strings.HasPrefix(zone, "_msdcs") ||
		zone == "..trustanchors" || zone == "rootdnsservers" || strings.HasSuffix(zone, ".in-addr.arpa") {
		return ""
	}
	if strings.HasSuffix(name, "."+zone) {
		return name
	}
	return name + "." + zone
}

// httpSPNHost returns the host (and port) of an HTTP/<host>[:port][/...]
// service principal name.
func httpSPNHost(spn string) string {
	if !strings.HasPrefix(strings.ToLower(spn), "http/") {
		return ""
	}
	host := spn[len("http/"):]
	if i := strings.IndexAny(host, "/@"); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSpace(host))
}

type candidateSet struct {
	order   []string
	sources map[string]map[string]bool
}

func newCandidateSet() *candidateSet {
	return &candidateSet{sources: map[string]map[string]bool{}}
}

func (s *candidateSet) add(host, source string) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return
	}
	if s.sources[host] == nil {
		s.sources[host] = map[string]bool{}
		s.order = append(s.order, host)
	}
	s.sources[host][source] = true
}

func (s *candidateSet) list() []SharePointCandidate {
	hosts := append([]string(nil), s.order...)
	sort.Strings(hosts)
	out := make([]SharePointCandidate, 0, len(hosts))
	for _, host := range hosts {
		var sources []string
		for source := range s.sources[host] {
			sources = append(sources, source)
		}
		sort.Strings(sources)
		out = append(out, SharePointCandidate{Host: host, Sources: sources})
	}
	return out
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

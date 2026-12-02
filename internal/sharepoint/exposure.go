package sharepoint

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Exposure kinds reported by ShareExposures.
const (
	// ExposureAnonymous: the site answers requests without credentials.
	ExposureAnonymous = "anonymous"
	// ExposureBroadGrant: a site, library or list grants access to everyone
	// or to all domain users.
	ExposureBroadGrant = "broad-grant"
)

// Exposure is a SharePoint permission that opens content to everyone.
type Exposure struct {
	Kind string
	// Path is the web-relative path of the library or list, or "" for the
	// site itself.
	Path      string
	Principal string
	Roles     []string
}

// ShareExposures checks a site for anonymous access and for permissions
// granted to everyone or to all domain users. Checks the account may not
// perform (reading permissions needs permission management rights) are
// skipped.
func (c *Client) ShareExposures(share string) []Exposure {
	web, err := c.web(share)
	if err != nil {
		return nil
	}
	webURL := c.webURL(web.serverRelative)
	if web.anonymousOnly {
		c.mu.Lock()
		anonymous := c.anonymous
		c.mu.Unlock()
		if anonymous {
			// An anonymous scan reports the site as readable without
			// credentials already.
			return nil
		}
		return []Exposure{{Kind: ExposureAnonymous}}
	}
	var out []Exposure
	c.mu.Lock()
	anonymous := c.anonymous
	c.mu.Unlock()
	if !anonymous && c.answersAnonymously(webURL) {
		out = append(out, Exposure{Kind: ExposureAnonymous})
	}
	var info struct {
		HasUniqueRoleAssignments bool `json:"HasUniqueRoleAssignments"`
	}
	isRoot := false
	if err := c.getJSON(webURL+"/_api/web?$select=HasUniqueRoleAssignments", &info); err == nil {
		var site struct {
			ServerRelativeURL string `json:"ServerRelativeUrl"`
		}
		if c.getJSON(webURL+"/_api/site?$select=ServerRelativeUrl", &site) == nil {
			isRoot = strings.EqualFold(strings.TrimRight(site.ServerRelativeURL, "/"), strings.TrimRight(web.serverRelative, "/"))
		}
		if info.HasUniqueRoleAssignments || isRoot {
			out = append(out, c.broadGrants(webURL, webURL+"/_api/web/roleassignments", "")...)
		}
	}
	var lists struct {
		Value []struct {
			ID                       string `json:"Id"`
			Hidden                   bool   `json:"Hidden"`
			BaseTemplate             int    `json:"BaseTemplate"`
			HasUniqueRoleAssignments bool   `json:"HasUniqueRoleAssignments"`
			RootFolder               struct {
				ServerRelativeURL string `json:"ServerRelativeUrl"`
			} `json:"RootFolder"`
		} `json:"value"`
	}
	if err := c.getJSON(webURL+"/_api/web/lists?$select=Id,Hidden,BaseTemplate,HasUniqueRoleAssignments,RootFolder/ServerRelativeUrl&$expand=RootFolder", &lists); err == nil {
		for _, list := range lists.Value {
			if list.Hidden || !list.HasUniqueRoleAssignments || (!libraryTemplates[list.BaseTemplate] && !listTemplates[list.BaseTemplate]) {
				continue
			}
			rel := relativeTo(web.serverRelative, list.RootFolder.ServerRelativeURL)
			out = append(out, c.broadGrants(webURL, fmt.Sprintf("%s/_api/web/lists(guid'%s')/roleassignments", webURL, list.ID), rel)...)
		}
	}
	return out
}

// answersAnonymously reports whether the site answers its REST endpoint
// without credentials.
func (c *Client) answersAnonymously(webURL string) bool {
	dial := c.opts.Dial
	if dial == nil {
		dial = NewDialer("", "")
	}
	transport := c.opts.Transport
	if transport == nil {
		transport = &http.Transport{Proxy: nil, DialContext: dial}
	}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.mu.Lock()
	base, agent := c.baseCtx, c.opts.UserAgent
	c.mu.Unlock()
	if base == nil {
		base = context.Background()
	}
	get := func(target string, accept string) (*http.Response, error) {
		if err := c.pacer.Wait(base); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(base, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if agent != "" {
			req.Header.Set("User-Agent", agent)
		}
		return client.Do(req)
	}
	// The REST endpoint answers anonymously only when the farm allows
	// anonymous REST calls, which it does not by default.
	if resp, err := get(webURL+"/_api/web?$select=Title", "application/json;odata=nometadata"); err == nil {
		var web struct {
			Title *string `json:"Title"`
		}
		ok := resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&web) == nil && web.Title != nil
		drain(resp)
		if ok {
			return true
		}
	}
	// The site's start page: anonymous sites answer it or redirect to their
	// home page; others answer 401 or redirect to sign-in.
	target := webURL + "/"
	for hop := 0; hop < 2; hop++ {
		resp, err := get(target, "")
		if err != nil {
			return false
		}
		drain(resp)
		switch {
		case resp.StatusCode == http.StatusOK:
			return true
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			location, err := resp.Location()
			if err != nil || !anonymousRedirect(webURL, location.String()) {
				return false
			}
			target = location.String()
		default:
			return false
		}
	}
	return false
}

// anonymousRedirect reports a redirect that stays on a page of the site
// rather than leading to sign-in or an access-denied page.
func anonymousRedirect(webURL, location string) bool {
	lower := strings.ToLower(location)
	for _, marker := range []string{"/_layouts/", "/_login", "/_windows", "authenticate.aspx", "accessdenied", "/_trust/"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	// SharePoint redirects to the address of the request's zone, which may
	// be another name of the web application: compare paths.
	site, err1 := url.Parse(webURL)
	target, err2 := url.Parse(location)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(target.Path), strings.ToLower(strings.TrimRight(site.Path, "/"))+"/")
}

type roleMember struct {
	ID            int    `json:"Id"`
	Title         string `json:"Title"`
	LoginName     string `json:"LoginName"`
	PrincipalType int    `json:"PrincipalType"`
}

// broadGrants returns the role assignments at endpoint that give everyone
// or all domain users more than limited access, directly or through a
// SharePoint group.
func (c *Client) broadGrants(webURL, endpoint, path string) []Exposure {
	var assignments struct {
		Value []struct {
			Member                 roleMember `json:"Member"`
			RoleDefinitionBindings []struct {
				Name string `json:"Name"`
			} `json:"RoleDefinitionBindings"`
		} `json:"value"`
	}
	if err := c.getJSON(endpoint+"?$expand=Member,RoleDefinitionBindings", &assignments); err != nil {
		return nil
	}
	var out []Exposure
	for _, assignment := range assignments.Value {
		var roles []string
		for _, binding := range assignment.RoleDefinitionBindings {
			if !strings.EqualFold(binding.Name, "Limited Access") && binding.Name != "" {
				roles = append(roles, binding.Name)
			}
		}
		if len(roles) == 0 {
			continue
		}
		sort.Strings(roles)
		members := []roleMember{assignment.Member}
		via := ""
		if assignment.Member.PrincipalType == 8 { // SharePoint group
			var users struct {
				Value []roleMember `json:"value"`
			}
			if c.getJSON(fmt.Sprintf("%s/_api/web/sitegroups/getbyid(%d)/users", webURL, assignment.Member.ID), &users) != nil {
				continue
			}
			members, via = users.Value, assignment.Member.Title
		}
		for _, member := range members {
			if !BroadPrincipal(member.LoginName, member.Title) {
				continue
			}
			principal := firstNonEmptyValue(member.Title, member.LoginName)
			if via != "" {
				principal += " (via group " + via + ")"
			}
			out = append(out, Exposure{Kind: ExposureBroadGrant, Path: path, Principal: principal, Roles: roles})
		}
	}
	return out
}

// BroadPrincipal reports principals that stand for everyone or all domain
// users: Everyone, All Users (windows), NT AUTHORITY\Authenticated Users and
// Domain Users (relative ID 513), as Windows names or claims.
func BroadPrincipal(login, title string) bool {
	login, title = strings.ToLower(strings.TrimSpace(login)), strings.ToLower(strings.TrimSpace(title))
	for _, marker := range []string{"c:0(.s|true", "c:0!.s|windows", "|s-1-5-11", "|s-1-1-0", `nt authority\authenticated users`} {
		if strings.Contains(login, marker) {
			return true
		}
	}
	if login == "everyone" || (strings.HasPrefix(login, "c:0+.w|s-1-5-21-") && strings.HasSuffix(login, "-513")) {
		return true
	}
	switch title {
	case "everyone", "all users (windows)", "all authenticated users", "domain users", "nt authority\\authenticated users", "alle", "alle brukere", "domenebrukere":
		return true
	}
	return strings.HasSuffix(title, `\domain users`)
}

func firstNonEmptyValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

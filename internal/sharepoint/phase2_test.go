package sharepoint

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"snablr/internal/smb"
)

// listServer serves one root web with a custom list (two items, one with an
// attachment) and the permission endpoints.
func listServer(t *testing.T, anonymous string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed := r.Header.Get("Authorization") != "" || r.Header.Get("X-Test-Auth") != ""
		p, q := r.URL.Path, r.URL.Query()
		switch {
		case p == "/_api/web" && !authed && anonymous != "rest":
			http.Error(w, "denied", http.StatusUnauthorized)
		case p == "/_api/web":
			writeJSON(w, map[string]any{"Title": "Portal", "ServerRelativeUrl": "/", "HasUniqueRoleAssignments": true})
		case p == "/" && !authed:
			switch anonymous {
			case "page":
				http.Redirect(w, r, "/SitePages/Home.aspx", http.StatusFound)
			case "login":
				http.Redirect(w, r, "/_layouts/15/Authenticate.aspx?Source=%2F", http.StatusFound)
			default:
				http.Error(w, "denied", http.StatusUnauthorized)
			}
		case p == "/SitePages/Home.aspx" && !authed:
			_, _ = w.Write([]byte("<html>home</html>"))
		case p == "/_api/site":
			writeJSON(w, map[string]any{"ServerRelativeUrl": "/", "Id": "site-1"})
		case p == "/_api/web/lists" && strings.Contains(q.Get("$select"), "DefaultViewUrl"):
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Id": "aaaaaaaa-0000-0000-0000-000000000001", "Title": "Kontoliste", "BaseTemplate": 100, "Hidden": false, "ItemCount": 2, "DefaultViewUrl": "/Lists/Kontoliste/AllItems.aspx", "LastItemModifiedDate": "2026-01-01T00:00:00Z", "RootFolder": map[string]any{"ServerRelativeUrl": "/Lists/Kontoliste"}},
			}})
		case p == "/_api/web/lists":
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Id": "aaaaaaaa-0000-0000-0000-000000000001", "Hidden": false, "BaseTemplate": 100, "HasUniqueRoleAssignments": false, "RootFolder": map[string]any{"ServerRelativeUrl": "/Lists/Kontoliste"}},
				{"Id": "bbbbbbbb-0000-0000-0000-000000000002", "Hidden": false, "BaseTemplate": 101, "HasUniqueRoleAssignments": true, "RootFolder": map[string]any{"ServerRelativeUrl": "/Prosjekter"}},
			}})
		case strings.HasSuffix(p, "/fields"):
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"InternalName": "Title", "Title": "Title", "TypeAsString": "Text"},
				{"InternalName": "Brukernavn", "Title": "Brukernavn", "TypeAsString": "Text"},
				{"InternalName": "Passord", "Title": "Passord", "TypeAsString": "Text"},
				{"InternalName": "Author", "Title": "Created By", "TypeAsString": "User"},
				{"InternalName": "_Hidden", "Title": "Hidden", "TypeAsString": "Text", "Hidden": true},
			}})
		case strings.HasSuffix(p, "/items") && strings.Contains(q.Get("$select"), "Attachments"):
			if strings.Contains(q.Get("$filter"), "gt 0") {
				writeJSON(w, map[string]any{"value": []map[string]any{{"ID": 1, "Attachments": false}, {"ID": 2, "Attachments": true}}})
			} else {
				writeJSON(w, map[string]any{"value": []any{}})
			}
		case strings.HasSuffix(p, "/items"):
			if strings.Contains(q.Get("$filter"), "gt 0") {
				writeJSON(w, map[string]any{"value": []map[string]any{
					{"ID": 1, "Title": "Ruter", "Brukernavn": "rtr_ops", "Passord": "Synth-Rtr, \"quoted\""},
					{"ID": 2, "Title": "Svitsj", "Brukernavn": "sw_ro", "Passord": nil},
				}})
			} else {
				writeJSON(w, map[string]any{"value": []any{}})
			}
		case strings.HasSuffix(p, "/items(2)/AttachmentFiles"):
			writeJSON(w, map[string]any{"value": []map[string]any{{"FileName": "ftp.txt", "ServerRelativeUrl": "/Lists/Kontoliste/Attachments/2/ftp.txt"}}})
		case p == "/_api/web/roleassignments":
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Member": map[string]any{"Id": 5, "Title": "Portal Visitors", "PrincipalType": 8}, "RoleDefinitionBindings": []map[string]any{{"Name": "Read"}}},
				{"Member": map[string]any{"Id": 6, "Title": "Everyone", "LoginName": "c:0(.s|true", "PrincipalType": 4}, "RoleDefinitionBindings": []map[string]any{{"Name": "Limited Access"}}},
			}})
		case p == "/_api/web/sitegroups/getbyid(5)/users":
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Title": "Some User", "LoginName": "i:0#.w|corp\\someone", "PrincipalType": 1},
				{"Title": "CORP\\Domain Users", "LoginName": "c:0+.w|s-1-5-21-1-2-3-513", "PrincipalType": 4},
			}})
		case strings.HasPrefix(p, "/_api/web/lists(guid'bbbbbbbb") && strings.HasSuffix(p, "/roleassignments"):
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Member": map[string]any{"Id": 7, "Title": "All Users (windows)", "LoginName": "c:0!.s|windows", "PrincipalType": 4}, "RoleDefinitionBindings": []map[string]any{{"Name": "Read"}}},
			}})
		case p == "/Lists/Kontoliste/Attachments/2/ftp.txt":
			_, _ = w.Write([]byte("ftp"))
		default:
			http.NotFound(w, r)
		}
	}))
}

type headerTransport struct{ base http.RoundTripper }

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Test-Auth", "1")
	return t.base.RoundTrip(r)
}

// connectAuthed connects with a transport that marks requests as
// authenticated; the anonymous check uses its own plain transport.
func connectAuthed(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c := NewClient(Options{Sites: []string{srv.URL}, Transport: headerTransport{base: http.DefaultTransport}})
	if err := c.ConnectWithAuth(srv.URL, smb.NewPasswordAuth("u", "corp", "p")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	c.opts.Transport = nil // the anonymous check must not reuse authentication
	return c
}

func TestListsExportItemsAndAttachments(t *testing.T) {
	srv := listServer(t, "")
	defer srv.Close()
	c := connectAuthed(t, srv)
	c.opts.Transport = headerTransport{base: http.DefaultTransport}
	var paths []string
	var export smb.RemoteFile
	if err := c.WalkShareWithOptions("/", smb.WalkOptions{}, func(f smb.RemoteFile) error {
		paths = append(paths, f.Path)
		if strings.HasSuffix(f.Path, ListExportSuffix) {
			export = f
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths, ","); got != "Lists/Kontoliste/AllItems.aspx?export=items.csv,Lists/Kontoliste/Attachments/2/ftp.txt" {
		t.Fatalf("walk = %s", got)
	}
	if export.Extension != ".csv" || export.Name != "AllItems.aspx?export=items.csv" {
		t.Fatalf("export file = %+v", export)
	}
	data, err := c.ReadFile("/", export.Path)
	if err != nil {
		t.Fatal(err)
	}
	want := "Title,Brukernavn,Passord\nRuter,rtr_ops,\"Synth-Rtr, \"\"quoted\"\"\"\nSvitsj,sw_ro,\n"
	if string(data) != want {
		t.Fatalf("export =\n%s\nwant\n%s", data, want)
	}
	if _, err := c.ReadFile("/", "Lists/Kontoliste/Attachments/2/ftp.txt"); err != nil {
		t.Fatalf("attachment read: %v", err)
	}
	if got := HrefURL("http://sp", "/", export.Path); got != "http://sp/Lists/Kontoliste/AllItems.aspx" {
		t.Fatalf("export link = %s", got)
	}
}

func TestShareExposures(t *testing.T) {
	for _, tc := range []struct {
		anonymous string
		want      bool
	}{{"", false}, {"rest", true}, {"page", true}, {"login", false}} {
		srv := listServer(t, tc.anonymous)
		c := connectAuthed(t, srv)
		c.opts.Transport = nil
		exposures := c.withAuthedTransport(func() []Exposure { return c.ShareExposures("/") })
		var got []string
		anonymous := false
		for _, e := range exposures {
			if e.Kind == ExposureAnonymous {
				anonymous = true
				continue
			}
			got = append(got, e.Path+"|"+e.Principal+"|"+strings.Join(e.Roles, "+"))
		}
		if anonymous != tc.want {
			t.Errorf("anonymous=%q: reported %v, want %v", tc.anonymous, anonymous, tc.want)
		}
		if strings.Join(got, ",") != "|CORP\\Domain Users (via group Portal Visitors)|Read,Prosjekter|All Users (windows)|Read" {
			t.Errorf("broad grants = %v", got)
		}
		srv.Close()
	}
}

// withAuthedTransport runs fn with the authenticated test transport for
// regular requests while the anonymous check builds its own.
func (c *Client) withAuthedTransport(fn func() []Exposure) []Exposure {
	c.mu.Lock()
	c.http.Transport = headerTransport{base: http.DefaultTransport}
	c.mu.Unlock()
	return fn()
}

func TestBroadPrincipal(t *testing.T) {
	for _, p := range [][2]string{{"c:0(.s|true", "Everyone"}, {"c:0!.s|windows", ""}, {"c:0+.w|s-1-5-11", ""}, {"", "NT AUTHORITY\\Authenticated Users"}, {"c:0+.w|s-1-5-21-1-2-3-513", ""}, {"", "CORP\\Domain Users"}} {
		if !BroadPrincipal(p[0], p[1]) {
			t.Errorf("%v not broad", p)
		}
	}
	for _, p := range [][2]string{{"i:0#.w|corp\\alice", "Alice"}, {"c:0+.w|s-1-5-21-1-2-3-512", "Domain Admins"}, {"", "Portal Members"}} {
		if BroadPrincipal(p[0], p[1]) {
			t.Errorf("%v reported as broad", p)
		}
	}
}

func TestSiteDeniedToAccountButAnonymousIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_api/web" && r.Header.Get("X-Test-Auth") != "":
			writeJSON(w, map[string]any{"Title": "Portal", "ServerRelativeUrl": "/"})
		case r.URL.Path == "/sites/pub/" && r.Header.Get("X-Test-Auth") == "":
			http.Redirect(w, r, "/sites/pub/SitePages/Home.aspx", http.StatusFound)
		case r.URL.Path == "/sites/pub/SitePages/Home.aspx" && r.Header.Get("X-Test-Auth") == "":
			_, _ = w.Write([]byte("home"))
		case r.URL.Path == "/_api/web/getsubwebsfilteredforcurrentuser(nwebtemplatefilter=-1,nconfigurationfilter=0)":
			writeJSON(w, map[string]any{"value": []any{}})
		default:
			http.Error(w, "denied", http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	c := NewClient(Options{Sites: []string{srv.URL, srv.URL + "/sites/pub"}, Transport: headerTransport{base: http.DefaultTransport}})
	if err := c.ConnectWithAuth(srv.URL, smb.NewPasswordAuth("u", "corp", "p")); err != nil {
		t.Fatal(err)
	}
	c.opts.Transport = nil
	shares, err := c.ListShares()
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 2 || shares[1].Name != "/sites/pub" || shares[1].Description != "(anonymous access only)" {
		t.Fatalf("shares = %+v", shares)
	}
	if err := c.WalkShareWithOptions("/sites/pub", smb.WalkOptions{}, func(smb.RemoteFile) error { t.Fatal("anonymous-only site walked"); return nil }); err != nil {
		t.Fatal(err)
	}
	if e := c.ShareExposures("/sites/pub"); len(e) != 1 || e[0].Kind != ExposureAnonymous {
		t.Fatalf("exposures = %+v", e)
	}
}

package sharepoint

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"snablr/internal/smb"
)

// fakeSharePoint serves the REST endpoints the client uses.
type fakeSharePoint struct {
	webs     map[string]string   // server-relative URL -> title
	subwebs  map[string][]string // web -> subwebs
	files    map[string]string   // server-relative file URL -> content
	history  map[string]string   // file URL -> old version content (version 512)
	denied   map[string]bool     // server-relative prefixes answering 401
	refused  map[string]int      // server-relative prefixes answering this status
	noAccess map[string]bool     // server-relative prefixes answering SharePoint's 401 access-denied error
	requests []string
}

var itemsFilter = regexp.MustCompile(`ID gt (\d+)`)

func (f *fakeSharePoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.URL.Path)
	for prefix := range f.denied {
		if strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
	}
	for prefix := range f.noAccess {
		if strings.HasPrefix(r.URL.Path, prefix) {
			w.Header().Set("Content-Type", "application/json;odata=nometadata")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"odata.error":{"code":"-2147024891, System.UnauthorizedAccessException","message":{"lang":"en-US","value":"Access denied."}}}`))
			return
		}
	}
	for prefix, status := range f.refused {
		if strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "refused", status)
			return
		}
	}
	p := r.URL.Path
	if i := strings.Index(p, "/_api/"); i >= 0 {
		web := p[:i]
		if web == "" {
			web = "/"
		}
		title, ok := f.webs[web]
		if !ok {
			http.NotFound(w, r)
			return
		}
		api := p[i+len("/_api/"):]
		switch {
		case api == "web":
			writeJSON(w, map[string]any{"Title": title, "ServerRelativeUrl": web})
		case strings.HasPrefix(api, "web/getsubwebsfilteredforcurrentuser"):
			var value []map[string]any
			for _, sub := range f.subwebs[web] {
				value = append(value, map[string]any{"ServerRelativeUrl": sub})
			}
			writeJSON(w, map[string]any{"value": value})
		case api == "web/lists":
			lib := strings.TrimRight(web, "/") + "/Docs"
			writeJSON(w, map[string]any{"value": []map[string]any{
				{"Id": "11111111-1111-1111-1111-111111111111", "Title": "Docs", "BaseTemplate": 101, "Hidden": false, "RootFolder": map[string]any{"ServerRelativeUrl": lib}},
				{"Id": "22222222-2222-2222-2222-222222222222", "Title": "Tasks", "BaseTemplate": 171, "Hidden": false, "RootFolder": map[string]any{"ServerRelativeUrl": web + "/Lists/Tasks"}},
				{"Id": "33333333-3333-3333-3333-333333333333", "Title": "Hidden", "BaseTemplate": 101, "Hidden": true, "RootFolder": map[string]any{"ServerRelativeUrl": web + "/_catalogs/x"}},
			}})
		case strings.HasPrefix(api, "web/lists(guid'11111111"):
			after := 0
			if m := itemsFilter.FindStringSubmatch(r.URL.Query().Get("$filter")); m != nil {
				after, _ = strconv.Atoi(m[1])
			}
			top, _ := strconv.Atoi(r.URL.Query().Get("$top"))
			lib := strings.TrimRight(web, "/") + "/Docs/"
			var value []map[string]any
			id := 0
			for _, name := range sortedKeys(f.files) {
				if !strings.HasPrefix(name, lib) {
					continue
				}
				id++
				if id <= after || len(value) >= top {
					continue
				}
				version := 512
				if _, ok := f.history[name]; ok {
					version = 1024
				}
				value = append(value, map[string]any{"ID": id, "FSObjType": 0, "FileRef": name, "Modified": "2026-01-02T03:04:05Z", "OData__UIVersion": version, "File": map[string]any{"Length": strconv.Itoa(len(f.files[name]))}})
			}
			writeJSON(w, map[string]any{"value": value})
		case strings.HasPrefix(api, "web/GetFileByServerRelativeUrl("):
			ref := strings.TrimSuffix(strings.TrimPrefix(api, "web/GetFileByServerRelativeUrl('"), "')/Versions")
			old := f.history[ref]
			histURL := "_vti_history/512" + strings.TrimPrefix(ref, strings.TrimRight(web, "/"))
			writeJSON(w, map[string]any{"value": []map[string]any{{"ID": 512, "Url": histURL, "Size": len(old), "Created": "2025-01-01T00:00:00Z"}}})
		default:
			http.NotFound(w, r)
		}
		return
	}
	content, ok := f.files[p]
	if !ok {
		for ref, old := range f.history {
			web := ref[:strings.Index(ref[1:], "/")+1]
			if p == web+"/_vti_history/512"+strings.TrimPrefix(ref, web) || p == "/_vti_history/512"+ref {
				content, ok = old, true
			}
		}
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=0-") {
		end, _ := strconv.Atoi(strings.TrimPrefix(rng, "bytes=0-"))
		if end+1 < len(content) {
			content = content[:end+1]
		}
		w.WriteHeader(http.StatusPartialContent)
	}
	_, _ = w.Write([]byte(content))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func newFake() *fakeSharePoint {
	return &fakeSharePoint{
		webs:    map[string]string{"/": "Portal", "/sites/a": "Site A", "/sites/a/sub": "Sub"},
		subwebs: map[string][]string{"/sites/a": {"/sites/a/sub"}},
		files: map[string]string{
			"/Docs/readme.txt":               "hello",
			"/Docs/Rutiner/vpn oppsett.txt":  "user: a / pass",
			"/sites/a/Docs/x.txt":            "x",
			"/sites/a/sub/Docs/Mapper/y.txt": "y",
		},
		history: map[string]string{"/Docs/Rutiner/vpn oppsett.txt": "old secret"},
		denied:  map[string]bool{},
	}
}

func connect(t *testing.T, srv *httptest.Server, sites ...string) *Client {
	t.Helper()
	full := make([]string, len(sites))
	for i, s := range sites {
		full[i] = srv.URL + s
	}
	c := NewClient(Options{Sites: full, MaxVersions: DefaultMaxVersions})
	c.SetOperationContext(t.Context(), 10*time.Second)
	if err := c.ConnectWithAuth(srv.URL, smb.NewNullAuth()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	return c
}

func walkAll(t *testing.T, c *Client, share string) []string {
	t.Helper()
	var paths []string
	if err := c.WalkShareWithOptions(share, smb.WalkOptions{}, func(f smb.RemoteFile) error {
		paths = append(paths, f.Path)
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", share, err)
	}
	return paths
}

func TestListSharesFindsSitesAndSubsites(t *testing.T) {
	srv := httptest.NewServer(newFake())
	defer srv.Close()
	c := connect(t, srv, "/", "/sites/a")
	shares, err := c.ListShares()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range shares {
		names = append(names, s.Name+"="+s.Description)
	}
	if got := strings.Join(names, ","); got != "/=Portal,/sites/a=Site A,/sites/a/sub=Sub" {
		t.Fatalf("shares = %s", got)
	}
}

func TestWalkReportsLibraryFilesAndEarlierVersions(t *testing.T) {
	fake := newFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := connect(t, srv, "/", "/sites/a")
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(walkAll(t, c, "/"), ",")
	want := "Docs/Rutiner/vpn oppsett.txt,_vti_history/512/Docs/Rutiner/vpn oppsett.txt,Docs/readme.txt"
	if got != want {
		t.Fatalf("root walk = %s\nwant %s", got, want)
	}
	if got := strings.Join(walkAll(t, c, "/sites/a/sub"), ","); got != "Docs/Mapper/y.txt" {
		t.Fatalf("subsite walk = %s", got)
	}
	for _, req := range fake.requests {
		if strings.Contains(req, "Tasks") || strings.Contains(req, "_catalogs") {
			t.Fatalf("walked a non-document or hidden list: %s", req)
		}
	}

	c.opts.MaxVersions = 0
	if got := strings.Join(walkAll(t, c, "/"), ","); strings.Contains(got, "_vti_history") {
		t.Fatalf("versions read with MaxVersions 0: %s", got)
	}
}

func TestWalkPagesLargeLibrariesByID(t *testing.T) {
	old := itemPageSize
	itemPageSize = 2
	defer func() { itemPageSize = old }()
	fake := newFake()
	for i := 0; i < 5; i++ {
		fake.files[fmt.Sprintf("/Docs/bulk/n%d.txt", i)] = "n"
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := connect(t, srv, "/")
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	var files int
	for _, p := range walkAll(t, c, "/") {
		if !strings.HasPrefix(p, "_vti_history") {
			files++
		}
	}
	if files != 7 {
		t.Fatalf("walk found %d files over pages of 2, want 7", files)
	}
}

func TestReadFileAndPrefixAndVersion(t *testing.T) {
	srv := httptest.NewServer(newFake())
	defer srv.Close()
	c := connect(t, srv, "/")
	c.SetMaxReadSize(1 << 20)
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	data, err := c.ReadFile("/", `Docs\Rutiner\vpn oppsett.txt`)
	if err != nil || string(data) != "user: a / pass" {
		t.Fatalf("ReadFile = %q, %v", data, err)
	}
	data, err = c.ReadFile("/", "_vti_history/512/Docs/Rutiner/vpn oppsett.txt")
	if err != nil || string(data) != "old secret" {
		t.Fatalf("ReadFile(version) = %q, %v", data, err)
	}
	data, err = c.ReadFilePrefix("/", "Docs/readme.txt", 3)
	if err != nil || string(data) != "hel" {
		t.Fatalf("ReadFilePrefix = %q, %v", data, err)
	}
	c.SetMaxReadSize(2)
	if _, err := c.ReadFile("/", "Docs/readme.txt"); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversized read err = %v", err)
	}
}

func TestDeniedSiteIsPermissionError(t *testing.T) {
	fake := newFake()
	fake.denied["/sites/a/Docs/x.txt"] = true
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := connect(t, srv, "/", "/sites/a")
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadFile("/sites/a", "Docs/x.txt"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("denied read err = %v, want permission", err)
	}
	fake.denied["/_api/web"] = true
	c2 := NewClient(Options{Sites: []string{srv.URL + "/"}})
	if err := c2.ConnectWithAuth(srv.URL, smb.NewNullAuth()); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("anonymous connect to a protected site err = %v", err)
	}
}

func TestOriginDisplayAndHelpers(t *testing.T) {
	if o, err := Origin("HTTP://Intranet:8080/sites/HR/"); err != nil || o != "http://intranet:8080" {
		t.Fatalf("Origin = %q, %v", o, err)
	}
	if _, err := Origin("intranet/sites/hr"); err == nil {
		t.Fatal("URL without scheme accepted")
	}
	if !IsHost("https://x") || IsHost("fileserver") || IsHost(`\\fileserver`) {
		t.Fatal("IsHost misclassifies hosts")
	}
	cases := [][4]string{
		{"http://sp", "/", "Felles/a b.txt", "http://sp/Felles/a b.txt"},
		{"http://sp", "/sites/hr", `Shared Documents\x.txt`, "http://sp/sites/hr/Shared Documents/x.txt"},
		{"http://sp", "/sites/hr", "/", "http://sp/sites/hr/"},
		{"http://sp", "/", "doc.docx!word/document.xml", "http://sp/doc.docx!word/document.xml"},
	}
	for _, tc := range cases {
		if got := DisplayURL(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("DisplayURL(%q,%q,%q) = %q, want %q", tc[0], tc[1], tc[2], got, tc[3])
		}
	}
	if got := HrefURL("http://sp", "/sites/hr", "Shared Documents/lønn.docx!word/document.xml"); got != "http://sp/sites/hr/Shared%20Documents/l%C3%B8nn.docx" {
		t.Fatalf("HrefURL = %q", got)
	}
	if relativeTo("/sites/a", "/sites/ab/x") != "" || relativeTo("/", "/Docs/x") != "Docs/x" || relativeTo("/sites/a", "/Sites/A/Docs/x") != "Docs/x" {
		t.Fatal("relativeTo mismatch")
	}
	opts := smb.WalkOptions{MaxDepth: 1, ExcludePaths: []string{"Docs/Private"}}
	if !pathAllowed("Docs/a.txt", opts) || pathAllowed("Docs/x/a.txt", opts) || pathAllowed("Docs/Private", smb.WalkOptions{ExcludePaths: []string{"docs/private"}}) {
		t.Fatal("pathAllowed mismatch")
	}
}

func TestConnectPassesOverMissingAndForbiddenSites(t *testing.T) {
	fake := newFake()
	fake.refused = map[string]int{"/sites/locked/": http.StatusForbidden}
	fake.noAccess = map[string]bool{"/sites/private/": true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := NewClient(Options{Sites: []string{srv.URL + "/sites/private", srv.URL + "/sites/gone", srv.URL + "/sites/locked", srv.URL + "/sites/a"}})
	c.SetOperationContext(t.Context(), 10*time.Second)
	if err := c.ConnectWithAuth(srv.URL, smb.Auth{Mode: smb.AuthModePassword, Username: "u", Password: "p"}); err != nil {
		t.Fatalf("connect with a readable fourth site: %v", err)
	}
}

func TestConnectStopsAtRejectedCredentials(t *testing.T) {
	fake := newFake()
	fake.denied["/sites/a/"] = true
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := NewClient(Options{Sites: []string{srv.URL + "/sites/a", srv.URL + "/"}})
	c.SetOperationContext(t.Context(), 10*time.Second)
	err := c.ConnectWithAuth(srv.URL, smb.Auth{Mode: smb.AuthModePassword, Username: "u", Password: "p"})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("connect err = %v, want permission", err)
	}
	if len(fake.requests) != 1 {
		t.Fatalf("credentials sent %d times after a 401, want once: %v", len(fake.requests), fake.requests)
	}
}

func TestVersionsFollowTheirFileThroughPathFilters(t *testing.T) {
	srv := httptest.NewServer(newFake())
	defer srv.Close()
	c := connect(t, srv, "/")
	if _, err := c.ListShares(); err != nil {
		t.Fatal(err)
	}
	walk := func(opts smb.WalkOptions) string {
		var got []string
		if err := c.WalkShareWithOptions("/", opts, func(f smb.RemoteFile) error {
			got = append(got, f.Path+"@"+f.ScopePath)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, ",")
	}
	want := "Docs/Rutiner/vpn oppsett.txt@,_vti_history/512/Docs/Rutiner/vpn oppsett.txt@Docs/Rutiner/vpn oppsett.txt"
	if got := walk(smb.WalkOptions{IncludePaths: []string{"Docs/Rutiner"}, MaxDepth: 2}); got != want {
		t.Fatalf("include+depth walk = %s\nwant %s", got, want)
	}
	if got := walk(smb.WalkOptions{ExcludePaths: []string{"Docs/Rutiner"}}); got != "Docs/readme.txt@" {
		t.Fatalf("exclude walk = %s", got)
	}
}

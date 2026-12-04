package sharepoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"snablr/internal/smb"
)

func TestProbeHostRecognisesSharePoint(t *testing.T) {
	sp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("MicrosoftSharePointTeamServices", "16.0.0.14326")
		w.Header().Set("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer sp.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) }))
	defer plain.Close()

	fp, ok := ProbeHost(context.Background(), strings.TrimPrefix(sp.URL, "http://"), nil, 2*time.Second)
	if !ok || fp.URL != sp.URL+"/" || fp.Version != "16.0.0.14326" {
		t.Fatalf("SharePoint probe = %+v, %v", fp, ok)
	}
	if fp, ok := ProbeHost(context.Background(), strings.TrimPrefix(plain.URL, "http://"), nil, 2*time.Second); ok {
		t.Fatalf("plain web server recognised as SharePoint: %+v", fp)
	}
}

func TestDiscoverSitesFromSearch(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/_api/web"):
			writeJSON(w, map[string]any{"ServerRelativeUrl": "/"})
		case r.URL.Path == "/_api/search/query":
			row := func(path string) map[string]any {
				return map[string]any{"Cells": []map[string]any{{"Key": "Rank", "Value": "1"}, {"Key": "Path", "Value": path}}}
			}
			rows := []map[string]any{row(srv.URL), row(srv.URL + "/sites/hr"), row("https://my.corp.example/personal/x")}
			if !strings.Contains(r.URL.RawQuery, "startrow=0") {
				rows = nil
			}
			writeJSON(w, map[string]any{"PrimaryQueryResult": map[string]any{"RelevantResults": map[string]any{"RowCount": len(rows), "TotalRows": 3, "Table": map[string]any{"Rows": rows}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := NewClient(Options{Sites: []string{srv.URL}})
	if err := c.ConnectWithAuth(srv.URL, smb.NewNullAuth()); err != nil {
		t.Fatal(err)
	}
	sites, err := c.DiscoverSites()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sites, ","); got != srv.URL+","+srv.URL+"/sites/hr,https://my.corp.example/personal/x" {
		t.Fatalf("sites = %s", got)
	}
}

func TestNewDialerWithoutFallbackDialsDirectly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	conn, err := NewDialer("", "")(context.Background(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn, err = NewDialer("192.0.2.1", "corp.example")(context.Background(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("IP address went through the DNS fallback: %v", err)
	}
	conn.Close()
}

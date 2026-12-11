package findings

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"snablr/internal/store"
)

func TestProviderListsScanMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modes.db")
	for _, scan := range []struct{ id, mode string }{{"normal-scan", store.ScanModeNormal}, {"stealth-scan", store.ScanModeStealth}, {"unrecorded-scan", ""}} {
		state, err := store.Open(path, store.Options{ScanID: scan.id, SnablrVersion: "test", Semantics: scan.id})
		if err != nil {
			t.Fatal(err)
		}
		if scan.mode != "" {
			if err := state.RecordScanSettings(scan.mode, struct{}{}, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		if err := state.Close(); err != nil {
			t.Fatal(err)
		}
	}
	provider, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	scans, err := provider.ListScans(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, scan := range scans {
		got[scan.ID] = scan.Mode
	}
	want := map[string]string{"normal-scan": "normal", "stealth-scan": "stealth", "unrecorded-scan": ""}
	for id, mode := range want {
		if mode2, ok := got[id]; !ok || mode2 != mode {
			t.Fatalf("scan %s mode = %q (listed %v), want %q", id, mode2, ok, mode)
		}
	}
}

func TestProviderListsScansFromDatabaseWithoutScanSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "older.db")
	state, err := store.Open(path, store.Options{ScanID: "older-scan", SnablrVersion: "test", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE scan_settings`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	provider, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	scans, err := provider.ListScans(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 1 || scans[0].ID != "older-scan" || scans[0].Mode != "" {
		t.Fatalf("unexpected scans: %#v", scans)
	}
}

func TestDisplayScanModeMarksStealthOnly(t *testing.T) {
	for input, want := range map[string]string{
		"stealth":  "  [stealth]",
		" STEALTH": "  [stealth]",
		"mixed":    "  [stealth+normal]",
		"normal":   "",
		"":         "",
		"\x1b[31m": "",
	} {
		if got := displayScanMode(input); got != want {
			t.Fatalf("displayScanMode(%q)=%q, want %q", input, got, want)
		}
	}
	if !strings.Contains(scanList([]Scan{{ID: "s", Status: "completed", Mode: "stealth"}}, 0), "[stealth]") {
		t.Fatal("scan list does not show the stealth marker")
	}
}

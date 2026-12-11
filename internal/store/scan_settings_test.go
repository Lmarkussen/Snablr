package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func readScanSettings(t *testing.T, path, scanID string) (string, string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode, settings string
	if err := db.QueryRow(`SELECT mode, settings FROM scan_settings WHERE scan_id=?`, scanID).Scan(&mode, &settings); err != nil {
		t.Fatal(err)
	}
	return mode, settings
}

func TestRecordScanSettingsStoresModeAndSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.db")
	state, err := Open(path, Options{ScanID: "stealth-scan", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"stealth": true, "worker_count": 1}
	if err := state.RecordScanSettings(" Stealth ", settings, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	mode, body := readScanSettings(t, path, "stealth-scan")
	if mode != ScanModeStealth {
		t.Fatalf("mode = %q, want %q", mode, ScanModeStealth)
	}
	if body != `{"stealth":true,"worker_count":1}` {
		t.Fatalf("settings = %s", body)
	}
}

func TestRecordScanSettingsMarksScanContinuedInOtherModeAsMixed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.db")
	state, err := Open(path, Options{ScanID: "continued", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := state.RecordScanSettings(ScanModeNormal, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.RecordScanSettings(ScanModeNormal, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if mode, _ := readScanSettings(t, path, "continued"); mode != ScanModeNormal {
		t.Fatalf("same mode twice = %q, want %q", mode, ScanModeNormal)
	}
	if err := state.RecordScanSettings(ScanModeStealth, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if mode, _ := readScanSettings(t, path, "continued"); mode != ScanModeMixed {
		t.Fatalf("mode after stealth continuation = %q, want %q", mode, ScanModeMixed)
	}
	if err := state.RecordScanSettings(ScanModeNormal, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if mode, _ := readScanSettings(t, path, "continued"); mode != ScanModeMixed {
		t.Fatalf("mixed scan went back to %q", mode)
	}
}

func TestRecordScanSettingsRejectsUnknownMode(t *testing.T) {
	state, err := Open(filepath.Join(t.TempDir(), "bad.db"), Options{ScanID: "bad", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	for _, mode := range []string{"", "mixed", "loud"} {
		if err := state.RecordScanSettings(mode, struct{}{}, time.Now()); err == nil {
			t.Fatalf("mode %q accepted", mode)
		}
	}
}

func TestSchemaFourDatabaseWithoutScanSettingsGetsTableOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "older.db")
	state, err := Open(path, Options{ScanID: "older", Semantics: "test"})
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

	state, err = Open(path, Options{ScanID: "newer", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.RecordScanSettings(ScanModeStealth, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if mode, _ := readScanSettings(t, path, "newer"); mode != ScanModeStealth {
		t.Fatalf("mode = %q", mode)
	}
}

func TestResetDatabaseClearsScanSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reset-settings.db")
	state, err := Open(path, Options{ScanID: "to-reset", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.RecordScanSettings(ScanModeStealth, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ResetDatabase(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM scan_settings`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("reset left %d scan_settings rows", count)
	}
}

// An older Snablr resets a database without knowing scan_settings; with
// foreign keys on, deleting the scans must still succeed.
func TestScanSettingsDoNotBlockResetByOlderSnablr(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-reset.db")
	state, err := Open(path, Options{ScanID: "recorded", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.RecordScanSettings(ScanModeStealth, struct{}{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM scan_labels; DELETE FROM scans`); err != nil {
		t.Fatalf("older reset failed: %v", err)
	}
}

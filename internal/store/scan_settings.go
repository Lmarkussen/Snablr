package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scan modes recorded in scan_settings. A scan continued in a different mode
// than it started in (resume or reuse) becomes ScanModeMixed.
const (
	ScanModeNormal  = "normal"
	ScanModeStealth = "stealth"
	ScanModeMixed   = "mixed"
)

// scanSettingsSchemaSQL records how each scan ran. The table has no foreign key
// to scans on purpose: an older Snablr that does not know the table can still
// reset the database with --flushdb. Rows it leaves behind name scan IDs that
// are never issued again.
const scanSettingsSchemaSQL = `CREATE TABLE IF NOT EXISTS scan_settings (scan_id TEXT PRIMARY KEY, mode TEXT NOT NULL, settings TEXT NOT NULL, updated_at TEXT NOT NULL);`

// RecordScanSettings stores the scan mode and the effective settings behind it
// for the current scan and waits for the write to commit.
func (s *SQLiteStore) RecordScanSettings(mode string, settings any, at time.Time) error {
	if s == nil {
		return errors.New("sqlite state store is nil")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != ScanModeNormal && mode != ScanModeStealth {
		return fmt.Errorf("unsupported scan mode %q", mode)
	}
	body, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode scan settings: %w", err)
	}
	if err := s.enqueue(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO scan_settings(scan_id,mode,settings,updated_at) VALUES(?,?,?,?) ON CONFLICT(scan_id) DO UPDATE SET mode=CASE WHEN scan_settings.mode=excluded.mode THEN excluded.mode ELSE ? END, settings=excluded.settings, updated_at=excluded.updated_at`, s.scanID, mode, string(body), at.UTC().Format(time.RFC3339Nano), ScanModeMixed)
		return err
	}); err != nil {
		return err
	}
	return s.Flush()
}

package app

import (
	"path/filepath"
	"testing"

	"snablr/internal/config"
	"snablr/internal/store"
)

func TestScanSettingsRecordStealthPreset(t *testing.T) {
	cfg := config.Default()
	applyScanOverrides(&cfg, ScanOptions{Stealth: true, StealthReadSensitive: true, Workstation: "WS-0142"})
	mode, settings := scanSettingsFor(cfg)
	if mode != store.ScanModeStealth {
		t.Fatalf("mode = %q", mode)
	}
	if !settings.Stealth || !settings.StealthReadSensitive || settings.WorkerCount != 1 || settings.FileDelay != config.StealthFileDelay ||
		settings.HostDelay != config.StealthHostDelay || settings.MaxFileSize != config.StealthMaxFileSize || settings.WIMEnabled ||
		!settings.WIMDeploymentTextOnly || settings.StealthMaxDeniedShares != config.StealthMaxDeniedShares || settings.Workstation != "WS-0142" {
		t.Fatalf("stealth settings not recorded: %+v", settings)
	}
}

func TestScanSettingsRecordNormalScan(t *testing.T) {
	cfg := config.Default()
	applyScanOverrides(&cfg, ScanOptions{StealthReadSensitive: true})
	mode, settings := scanSettingsFor(cfg)
	if mode != store.ScanModeNormal || settings.Stealth || settings.StealthReadSensitive || settings.StealthMaxDeniedShares != 0 {
		t.Fatalf("normal scan recorded as %q %+v", mode, settings)
	}
}

func TestRecordScanSettingsWritesCurrentScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.db")
	state, err := store.Open(path, store.Options{ScanID: "app-scan", Semantics: "test"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	config.ApplyStealth(&cfg)
	if err := recordScanSettings(state, cfg); err != nil {
		t.Fatal(err)
	}
	if err := recordScanSettings(nil, cfg); err != nil {
		t.Fatalf("nil store: %v", err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
}

package app

import (
	"time"

	"snablr/internal/config"
	"snablr/internal/store"
)

// scanSettings are the effective settings that tell a stealth scan from a
// normal one, stored with the scan so Finder can show how it ran.
type scanSettings struct {
	Stealth                bool   `json:"stealth"`
	StealthReadSensitive   bool   `json:"stealth_read_sensitive,omitempty"`
	StealthMaxDeniedShares int    `json:"stealth_max_denied_shares,omitempty"`
	WorkerCount            int    `json:"worker_count"`
	FileDelay              string `json:"file_delay,omitempty"`
	HostDelay              string `json:"host_delay,omitempty"`
	MaxFileSize            int64  `json:"max_file_size"`
	SkipReachabilityCheck  bool   `json:"skip_reachability_check,omitempty"`
	Workstation            string `json:"workstation,omitempty"`
	WIMEnabled             bool   `json:"wim_enabled"`
	WIMDeploymentTextOnly  bool   `json:"wim_deployment_text_only,omitempty"`
	MaxDeploymentReadBytes int64  `json:"max_deployment_read_bytes,omitempty"`
}

func scanSettingsFor(cfg config.Config) (string, scanSettings) {
	mode := store.ScanModeNormal
	if cfg.Scan.Stealth {
		mode = store.ScanModeStealth
	}
	return mode, scanSettings{
		Stealth:                cfg.Scan.Stealth,
		StealthReadSensitive:   cfg.Scan.Stealth && cfg.Scan.StealthReadSensitive,
		StealthMaxDeniedShares: stealthOnlyInt(cfg.Scan.Stealth, cfg.Scan.StealthMaxDeniedShares),
		WorkerCount:            cfg.Scan.WorkerCount,
		FileDelay:              cfg.Scan.FileDelay,
		HostDelay:              cfg.Scan.HostDelay,
		MaxFileSize:            cfg.Scan.MaxFileSize,
		SkipReachabilityCheck:  cfg.Scan.SkipReachabilityCheck,
		Workstation:            cfg.Scan.Workstation,
		WIMEnabled:             cfg.WIM.Enabled,
		WIMDeploymentTextOnly:  cfg.WIM.DeploymentTextOnly,
		MaxDeploymentReadBytes: cfg.WIM.MaxDeploymentReadBytes,
	}
}

func stealthOnlyInt(stealth bool, value int) int {
	if !stealth {
		return 0
	}
	return value
}

func recordScanSettings(shadow *store.SQLiteStore, cfg config.Config) error {
	if shadow == nil {
		return nil
	}
	mode, settings := scanSettingsFor(cfg)
	return shadow.RecordScanSettings(mode, settings, time.Now().UTC())
}

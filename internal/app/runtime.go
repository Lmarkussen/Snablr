package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"snablr/internal/config"
	"snablr/internal/diff"
	"snablr/internal/discovery"
	"snablr/internal/rules"
	"snablr/internal/scanner"
	"snablr/internal/sharepoint"
	"snablr/internal/smb"
	"snablr/internal/smbkerberos"
	"snablr/pkg/logx"
)

func loadRuntime(configPath, logLevelOverride, rulesDirOverride string) (config.Config, *logx.Logger, *rules.Manager, error) {
	cfg, logger, err := loadConfigAndLogger(configPath, logLevelOverride)
	if err != nil {
		return config.Config{}, nil, nil, fmt.Errorf("load config: %w", err)
	}
	if strings.TrimSpace(rulesDirOverride) != "" {
		cfg.Rules.Directory = rulesDirOverride
	}

	manager, err := loadRuleManager(cfg, logger)
	if err != nil {
		return config.Config{}, nil, nil, err
	}
	return cfg, logger, manager, nil
}

func loadRuleManager(cfg config.Config, logger *logx.Logger) (*rules.Manager, error) {
	manager, ruleErrs, err := rules.LoadManager(cfg.RulePaths(), cfg.Rules.FailOnInvalid, rules.ManagerOptions{})
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	for _, ruleErr := range ruleErrs {
		logger.Warnf("rule warning: %v", ruleErr)
	}
	return manager, nil
}

func loadConfigAndLogger(configPath, logLevelOverride string) (config.Config, *logx.Logger, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return config.Config{}, nil, err
	}
	if strings.TrimSpace(logLevelOverride) != "" {
		cfg.App.LogLevel = logLevelOverride
	}
	return cfg, logx.New(cfg.App.LogLevel), nil
}

func applyScanOverrides(cfg *config.Config, opts ScanOptions) {
	if strings.TrimSpace(opts.Profile) != "" {
		_ = config.ApplyScanProfile(cfg, opts.Profile)
	}
	// Stealth is a preset: options given explicitly below override it.
	if opts.Stealth {
		config.ApplyStealth(cfg)
	}
	if opts.StealthReadSensitive {
		cfg.Scan.StealthReadSensitive = true
	}
	if strings.TrimSpace(opts.Workstation) != "" {
		cfg.Scan.Workstation = strings.TrimSpace(opts.Workstation)
	}
	if strings.TrimSpace(opts.FileDelay) != "" {
		cfg.Scan.FileDelay = opts.FileDelay
	}
	if strings.TrimSpace(opts.HostDelay) != "" {
		cfg.Scan.HostDelay = opts.HostDelay
	}
	if len(opts.Targets) > 0 {
		cfg.Scan.Targets = append([]string{}, opts.Targets...)
	}
	if strings.TrimSpace(opts.TargetsFile) != "" {
		cfg.Scan.TargetsFile = opts.TargetsFile
	}
	if strings.TrimSpace(opts.Profile) != "" {
		cfg.Scan.Profile = opts.Profile
	}
	if strings.TrimSpace(opts.AuthMode) != "" {
		cfg.Scan.AuthMode = opts.AuthMode
	}
	if strings.TrimSpace(opts.SMBAuth) != "" {
		cfg.Scan.SMBAuth = opts.SMBAuth
	}
	if strings.TrimSpace(opts.ShareWordlist) != "" {
		cfg.Scan.ShareWordlist = opts.ShareWordlist
	}
	if len(opts.SharePoint) > 0 {
		cfg.Scan.SharePoint = append([]string{}, opts.SharePoint...)
	}
	if opts.DiscoverSharePoint {
		cfg.Scan.DiscoverSharePoint = true
	}
	if opts.SharePointVersions != nil {
		versions := *opts.SharePointVersions
		cfg.Scan.SharePointVersions = &versions
	}
	if opts.SharePointToken != "" {
		cfg.Scan.SharePointToken = opts.SharePointToken
	}
	if opts.SharePointDeviceCode {
		cfg.Scan.SharePointDeviceCode = true
	}
	if strings.TrimSpace(opts.Username) != "" {
		cfg.Scan.Username = opts.Username
	}
	if opts.Password != "" {
		cfg.Scan.Password = opts.Password
	}
	if opts.NTHash != "" {
		cfg.Scan.NTHash = opts.NTHash
	}
	if strings.TrimSpace(opts.KerberosCCache) != "" {
		cfg.Scan.KerberosCCache = opts.KerberosCCache
	}
	if strings.TrimSpace(opts.SMBHostname) != "" {
		cfg.Scan.SMBHostname = opts.SMBHostname
	}
	if strings.TrimSpace(opts.SMBSPN) != "" {
		cfg.Scan.SMBSPN = opts.SMBSPN
	}
	if strings.TrimSpace(opts.LDAPSPN) != "" {
		cfg.Scan.LDAPSPN = opts.LDAPSPN
	}
	if len(opts.Share) > 0 {
		cfg.Scan.Share = append([]string{}, opts.Share...)
	}
	if len(opts.ExcludeShare) > 0 {
		cfg.Scan.ExcludeShare = append([]string{}, opts.ExcludeShare...)
	}
	if len(opts.Path) > 0 {
		cfg.Scan.Path = append([]string{}, opts.Path...)
	}
	if len(opts.ExcludePath) > 0 {
		cfg.Scan.ExcludePath = append([]string{}, opts.ExcludePath...)
	}
	if opts.MaxDepth > 0 {
		cfg.Scan.MaxDepth = opts.MaxDepth
	}
	if strings.TrimSpace(opts.RulesDirectory) != "" {
		cfg.Rules.Directory = opts.RulesDirectory
	}
	if opts.WorkerCount != nil {
		cfg.Scan.WorkerCount = *opts.WorkerCount
	}
	if opts.LowMemory {
		cfg.Scan.LowMemory = true
		if opts.WorkerCount == nil && !cfg.Scan.Stealth {
			cfg.Scan.WorkerCount = 2
		}
	}
	if opts.MaxFileSize > 0 {
		cfg.Scan.MaxFileSize = opts.MaxFileSize
	}
	if strings.TrimSpace(opts.Domain) != "" {
		cfg.Scan.Domain = opts.Domain
	}
	if opts.NoLDAP {
		cfg.Scan.NoLDAP = true
	}
	if strings.TrimSpace(opts.DomainController) != "" {
		cfg.Scan.DomainController = opts.DomainController
	}
	if strings.TrimSpace(opts.BaseDN) != "" {
		cfg.Scan.BaseDN = opts.BaseDN
	}
	if opts.DiscoverDFS {
		cfg.Scan.DiscoverDFS = true
	}
	if opts.PrioritizeADShares {
		cfg.Scan.PrioritizeADShares = true
	}
	if opts.OnlyADShares {
		cfg.Scan.OnlyADShares = true
	}
	if strings.TrimSpace(opts.Baseline) != "" {
		cfg.Scan.Baseline = opts.Baseline
	}
	if strings.TrimSpace(opts.SeedManifest) != "" {
		cfg.Scan.SeedManifest = opts.SeedManifest
	}
	if opts.ValidationMode {
		cfg.Scan.ValidationMode = true
	}
	if strings.TrimSpace(opts.MaxScanTime) != "" {
		cfg.Scan.MaxScanTime = opts.MaxScanTime
	}
	if opts.Resume {
		cfg.Scan.Resume = true
	}
	if strings.TrimSpace(opts.SQLiteStateFile) != "" {
		cfg.Scan.SQLiteStateFile = opts.SQLiteStateFile
	}
	if strings.TrimSpace(opts.DatabaseName) != "" {
		cfg.Scan.SQLiteStateFile = opts.DatabaseName
	}
	if strings.TrimSpace(opts.FlushDatabase) != "" {
		cfg.Scan.SQLiteStateFile = opts.FlushDatabase
	}
	if opts.ForceRescan {
		cfg.Scan.ForceRescan = true
	}
	if opts.SkipReachabilityCheck {
		cfg.Scan.SkipReachabilityCheck = true
	}
	if opts.ReachabilityTimeoutSeconds > 0 {
		cfg.Scan.ReachabilityTimeoutSeconds = opts.ReachabilityTimeoutSeconds
	}
	if opts.SMBTimeoutSeconds > 0 {
		cfg.Scan.SMBTimeoutSeconds = opts.SMBTimeoutSeconds
	}
	// Scan exports are intentionally owned by the scan lifecycle. Legacy
	// output settings in YAML must not silently reactivate removed exporters.
	cfg.Output.Format = "console"
	cfg.Output.JSONOut = ""
	cfg.Output.HTMLOut = ""
	cfg.Output.CSVOut = ""
	cfg.Output.MDOut = ""
	cfg.Output.CredsOut = ""
	if opts.NoTUI {
		cfg.Output.NoTUI = true
	}
	if opts.NoColor {
		cfg.Output.NoColor = true
	}
	if strings.TrimSpace(opts.ScannedTargetsOut) != "" {
		cfg.Output.ScannedTargetsOut = opts.ScannedTargetsOut
	}
	if opts.ReportBackupArtifacts {
		cfg.Output.ReportBackupArtifacts = true
	}
	if opts.WIMEnabled != nil {
		cfg.WIM.Enabled = *opts.WIMEnabled
	}
	if opts.WIMAutoMaxSize != nil {
		cfg.WIM.AutoWIMMaxSize = *opts.WIMAutoMaxSize
	}
	if opts.WIMAllowLarge != nil {
		cfg.WIM.AllowLargeWIMs = *opts.WIMAllowLarge
	}
	if opts.WIMMaxSize != nil {
		cfg.WIM.MaxWIMSize = *opts.WIMMaxSize
	}
	if opts.WIMMaxMembers != nil {
		cfg.WIM.MaxMembers = *opts.WIMMaxMembers
	}
	if opts.WIMMaxMemberBytes != nil {
		cfg.WIM.MaxMemberBytes = *opts.WIMMaxMemberBytes
	}
	if opts.WIMMaxTotalBytes != nil {
		cfg.WIM.MaxTotalBytes = *opts.WIMMaxTotalBytes
	}
	if opts.WIMMaxBinaryArtifacts != nil {
		cfg.WIM.MaxBinaryArtifacts = *opts.WIMMaxBinaryArtifacts
	}
	if opts.WIMMaxBinaryBytes != nil {
		cfg.WIM.MaxBinaryBytes = *opts.WIMMaxBinaryBytes
	}
	if opts.WIMMaxSAMBytes != nil {
		cfg.WIM.MaxSAMBytes = *opts.WIMMaxSAMBytes
	}
	if opts.WIMMaxSYSTEMBytes != nil {
		cfg.WIM.MaxSYSTEMBytes = *opts.WIMMaxSYSTEMBytes
	}
	if opts.WIMMaxSECURITYBytes != nil {
		cfg.WIM.MaxSECURITYBytes = *opts.WIMMaxSECURITYBytes
	}
	if opts.WIMMaxNTDSBytes != nil {
		cfg.WIM.MaxNTDSBytes = *opts.WIMMaxNTDSBytes
	}
	if opts.WIMMaxImages != nil {
		cfg.WIM.MaxImages = *opts.WIMMaxImages
	}
	if strings.TrimSpace(opts.LogLevel) != "" {
		cfg.App.LogLevel = opts.LogLevel
	}
}

func applyDiscoverOverrides(cfg *config.Config, opts DiscoverOptions) {
	if len(opts.Targets) > 0 {
		cfg.Scan.Targets = append([]string{}, opts.Targets...)
	}
	if strings.TrimSpace(opts.TargetsFile) != "" {
		cfg.Scan.TargetsFile = opts.TargetsFile
	}
	if strings.TrimSpace(opts.AuthMode) != "" {
		cfg.Scan.AuthMode = opts.AuthMode
	}
	if strings.TrimSpace(opts.Username) != "" {
		cfg.Scan.Username = opts.Username
	}
	if opts.Password != "" {
		cfg.Scan.Password = opts.Password
	}
	if strings.TrimSpace(opts.KerberosCCache) != "" {
		cfg.Scan.KerberosCCache = opts.KerberosCCache
	}
	if strings.TrimSpace(opts.LDAPSPN) != "" {
		cfg.Scan.LDAPSPN = opts.LDAPSPN
	}
	if strings.TrimSpace(opts.Domain) != "" {
		cfg.Scan.Domain = opts.Domain
	}
	if opts.NoLDAP {
		cfg.Scan.NoLDAP = true
	}
	if strings.TrimSpace(opts.DomainController) != "" {
		cfg.Scan.DomainController = opts.DomainController
	}
	if strings.TrimSpace(opts.BaseDN) != "" {
		cfg.Scan.BaseDN = opts.BaseDN
	}
	if opts.DiscoverDFS {
		cfg.Scan.DiscoverDFS = true
	}
	if opts.SkipReachabilityCheck {
		cfg.Scan.SkipReachabilityCheck = true
	}
	if opts.ReachabilityTimeoutSeconds > 0 {
		cfg.Scan.ReachabilityTimeoutSeconds = opts.ReachabilityTimeoutSeconds
	}
	if strings.TrimSpace(opts.LogLevel) != "" {
		cfg.App.LogLevel = opts.LogLevel
	}
}

func validateScanConfig(cfg config.Config) error {
	if cfg.Scan.Resume && cfg.Scan.ForceRescan {
		return fmt.Errorf("--resume and --force-rescan cannot be used together; choose resume or a fresh force-rescan")
	}
	if _, _, err := config.ParseDelayRange(cfg.Scan.FileDelay); err != nil {
		return fmt.Errorf("--file-delay: %w", err)
	}
	if _, _, err := config.ParseDelayRange(cfg.Scan.HostDelay); err != nil {
		return fmt.Errorf("--host-delay: %w", err)
	}
	authMode := normalizeLDAPAuthMode(cfg.Scan.AuthMode)
	if authMode != discovery.AuthModePassword && authMode != discovery.AuthModeKerberos {
		return fmt.Errorf("unsupported auth mode %q: use password or kerberos", cfg.Scan.AuthMode)
	}
	if err := validateSharePointOnline(cfg.Scan); err != nil {
		return err
	}
	if sharePointOnlineOnly(cfg.Scan) {
		// The Entra ID token is the scan's only credential.
		return validateScanLimits(cfg)
	}
	smbAuthMode := strings.ToLower(strings.TrimSpace(cfg.Scan.SMBAuth))
	if smbAuthMode == "" {
		smbAuthMode = string(smb.AuthModePassword)
	}
	if smb.CredentialFree(smb.AuthMode(smbAuthMode)) {
		if err := validateCredentialFreeScan(cfg.Scan, smb.AuthMode(smbAuthMode)); err != nil {
			return err
		}
		return validateScanLimits(cfg)
	}
	if strings.TrimSpace(cfg.Scan.ShareWordlist) != "" {
		return fmt.Errorf("--share-wordlist is only used with --null-session or --guest")
	}
	if smbAuthMode == string(smb.AuthModeKerberos) {
		ccache, err := smbkerberos.ResolveCCache(cfg.Scan.KerberosCCache)
		if err != nil {
			return err
		}
		if err := smbkerberos.ValidateCCache(ccache); err != nil {
			return err
		}
		if cfg.Scan.Password != "" || cfg.Scan.NTHash != "" {
			return fmt.Errorf("password and NT hash cannot be supplied with SMB Kerberos authentication")
		}
		if len(cfg.Scan.Targets) > 0 && strings.TrimSpace(cfg.Scan.SMBHostname) == "" && strings.TrimSpace(cfg.Scan.SMBSPN) == "" {
			for _, target := range cfg.Scan.Targets {
				if host := strings.TrimSpace(target); host != "" && net.ParseIP(host) != nil {
					return fmt.Errorf("SMB Kerberos requires --smb-hostname or --smb-spn for IP targets")
				}
			}
		}
	}
	if smbAuthMode != string(smb.AuthModePassword) && smbAuthMode != string(smb.AuthModeNTHash) && smbAuthMode != string(smb.AuthModeKerberos) {
		return fmt.Errorf("unsupported SMB authentication mode %q: use password, ntlm-hash, kerberos, null, or guest", cfg.Scan.SMBAuth)
	}
	if strings.TrimSpace(cfg.Scan.Username) == "" && smbAuthMode != string(smb.AuthModeKerberos) {
		if authMode == discovery.AuthModeKerberos {
			return fmt.Errorf("missing SMB username: SMB authentication is configured separately from LDAP discovery")
		}
		return fmt.Errorf("missing SMB username: set scan.username in config or pass --username (run `snablr scan --help` for examples)")
	}
	if smbAuthMode == string(smb.AuthModeNTHash) {
		if cfg.Scan.Password != "" {
			return fmt.Errorf("password cannot be supplied with SMB NTLM-hash authentication")
		}
		if strings.TrimSpace(cfg.Scan.NTHash) == "" {
			return fmt.Errorf("missing NT hash: set scan.nt_hash or pass --nt-hash")
		}
		if _, err := smb.ParseNTHash(cfg.Scan.NTHash); err != nil {
			return err
		}
	} else {
		if cfg.Scan.NTHash != "" {
			return fmt.Errorf("NT hash cannot be supplied with SMB password authentication")
		}
	}
	if smbAuthMode == string(smb.AuthModePassword) && cfg.Scan.Password == "" {
		if authMode == discovery.AuthModeKerberos {
			return fmt.Errorf("missing SMB password: SMB authentication is configured separately from LDAP discovery")
		}
		return fmt.Errorf("missing SMB password: set scan.password in config or pass --password (run `snablr scan --help` for examples)")
	}
	return validateScanLimits(cfg)
}

// validateCredentialFreeScan checks a null-session or guest scan. Without
// credentials there is no LDAP discovery, so targets must be given.
func validateCredentialFreeScan(scan config.ScanConfig, mode smb.AuthMode) error {
	flagName := "--null-session"
	if mode == smb.AuthModeGuest {
		flagName = "--guest"
	}
	if len(scan.Targets) == 0 && strings.TrimSpace(scan.TargetsFile) == "" && len(scan.SharePoint) == 0 {
		return fmt.Errorf("%s needs targets: pass --targets, --targets-file or --sharepoint (LDAP discovery needs credentials)", flagName)
	}
	if scan.DiscoverDFS {
		return fmt.Errorf("%s cannot be combined with --discover-dfs: DFS discovery uses LDAP and needs credentials", flagName)
	}
	if scan.Password != "" || scan.NTHash != "" {
		return fmt.Errorf("%s takes no password or NT hash", flagName)
	}
	if strings.TrimSpace(scan.KerberosCCache) != "" {
		return fmt.Errorf("%s cannot be combined with Kerberos", flagName)
	}
	if mode == smb.AuthModeNull && (strings.TrimSpace(scan.Username) != "" || strings.TrimSpace(scan.Domain) != "") {
		return fmt.Errorf("--null-session takes no user name or domain; use --guest --username NAME to log on as a guest user")
	}
	if strings.TrimSpace(scan.ShareWordlist) != "" {
		if _, err := loadShareWordlist(scan.ShareWordlist); err != nil {
			return err
		}
	}
	return nil
}

// validateScanLimits checks the scan settings shared by every authentication
// mode.
func validateScanLimits(cfg config.Config) error {
	if err := validateSharePointTargets(cfg.Scan); err != nil {
		return err
	}
	if _, err := cfg.Scan.MaxScanDuration(); err != nil {
		return err
	}
	if cfg.Scan.MaxDepth < 0 {
		return fmt.Errorf("max_depth cannot be negative")
	}
	if cfg.Archives.AutoZIPMaxSize < 0 {
		return fmt.Errorf("archives.auto_zip_max_size cannot be negative")
	}
	if cfg.Archives.MaxZIPSize < 0 {
		return fmt.Errorf("archives.max_zip_size cannot be negative")
	}
	if cfg.Archives.AutoTARMaxSize < 0 {
		return fmt.Errorf("archives.auto_tar_max_size cannot be negative")
	}
	if cfg.Archives.MaxTARSize < 0 {
		return fmt.Errorf("archives.max_tar_size cannot be negative")
	}
	if cfg.Archives.MaxMembers < 0 {
		return fmt.Errorf("archives.max_members cannot be negative")
	}
	if cfg.Archives.MaxMemberBytes < 0 {
		return fmt.Errorf("archives.max_member_bytes cannot be negative")
	}
	if cfg.Archives.MaxTotalUncompressed < 0 {
		return fmt.Errorf("archives.max_total_uncompressed_bytes cannot be negative")
	}
	if cfg.Archives.AllowLargeZIPs && cfg.Archives.MaxZIPSize > 0 && cfg.Archives.MaxZIPSize < cfg.Archives.AutoZIPMaxSize {
		return fmt.Errorf("archives.max_zip_size must be greater than or equal to archives.auto_zip_max_size when allow_large_zips is enabled")
	}
	if cfg.Archives.AllowLargeTARs && cfg.Archives.MaxTARSize > 0 && cfg.Archives.MaxTARSize < cfg.Archives.AutoTARMaxSize {
		return fmt.Errorf("archives.max_tar_size must be greater than or equal to archives.auto_tar_max_size when allow_large_tars is enabled")
	}
	if cfg.WIM.AutoWIMMaxSize < 0 {
		return fmt.Errorf("wim.auto_wim_max_size cannot be negative")
	}
	if cfg.WIM.MaxWIMSize < 0 {
		return fmt.Errorf("wim.max_wim_size cannot be negative")
	}
	if cfg.WIM.MaxDeploymentReadBytes < 0 {
		return fmt.Errorf("wim.max_deployment_read_bytes cannot be negative")
	}
	if cfg.WIM.MaxMembers < 0 {
		return fmt.Errorf("wim.max_members cannot be negative")
	}
	if cfg.WIM.MaxMemberBytes < 0 {
		return fmt.Errorf("wim.max_member_bytes cannot be negative")
	}
	if cfg.WIM.MaxTotalBytes < 0 {
		return fmt.Errorf("wim.max_total_bytes cannot be negative")
	}
	if cfg.WIM.MaxBinaryArtifacts < 0 || cfg.WIM.MaxImages < 0 {
		return fmt.Errorf("wim binary artifact and image limits cannot be negative")
	}
	if cfg.WIM.MaxBinaryBytes < 0 || cfg.WIM.MaxSAMBytes < 0 || cfg.WIM.MaxSYSTEMBytes < 0 || cfg.WIM.MaxSECURITYBytes < 0 || cfg.WIM.MaxNTDSBytes < 0 {
		return fmt.Errorf("wim binary byte limits cannot be negative")
	}
	if cfg.WIM.Enabled {
		if cfg.WIM.AutoWIMMaxSize == 0 {
			return fmt.Errorf("wim.auto_wim_max_size must be greater than zero when WIM inspection is enabled")
		}
		if cfg.WIM.MaxWIMSize == 0 {
			return fmt.Errorf("wim.max_wim_size must be greater than zero when WIM inspection is enabled")
		}
		if cfg.WIM.MaxMembers == 0 {
			return fmt.Errorf("wim.max_members must be greater than zero when WIM inspection is enabled")
		}
		if cfg.WIM.MaxMemberBytes == 0 {
			return fmt.Errorf("wim.max_member_bytes must be greater than zero when WIM inspection is enabled")
		}
		if cfg.WIM.MaxTotalBytes == 0 {
			return fmt.Errorf("wim.max_total_bytes must be greater than zero when WIM inspection is enabled")
		}
	}
	if cfg.WIM.MaxWIMSize < cfg.WIM.AutoWIMMaxSize {
		return fmt.Errorf("wim.max_wim_size must be greater than or equal to wim.auto_wim_max_size")
	}
	if cfg.WIM.MaxTotalBytes < cfg.WIM.MaxMemberBytes {
		return fmt.Errorf("wim.max_total_bytes must be greater than or equal to wim.max_member_bytes")
	}
	if cfg.Suppression.SampleLimit < 0 {
		return fmt.Errorf("suppression.sample_limit cannot be negative")
	}
	seenSuppressionIDs := make(map[string]struct{}, len(cfg.Suppression.Rules))
	for idx, rule := range cfg.Suppression.Rules {
		if !rule.Enabled {
			continue
		}
		if strings.TrimSpace(rule.ID) == "" {
			return fmt.Errorf("suppression.rules[%d] is missing id", idx)
		}
		id := strings.ToLower(strings.TrimSpace(rule.ID))
		if _, ok := seenSuppressionIDs[id]; ok {
			return fmt.Errorf("duplicate suppression rule id %q", rule.ID)
		}
		seenSuppressionIDs[id] = struct{}{}
		if strings.TrimSpace(rule.Reason) == "" {
			return fmt.Errorf("suppression rule %q is missing reason", rule.ID)
		}
		if len(rule.Hosts) == 0 && len(rule.Shares) == 0 && len(rule.RuleIDs) == 0 && len(rule.Categories) == 0 && len(rule.ExactPaths) == 0 && len(rule.PathPrefixes) == 0 && len(rule.PathContains) == 0 && len(rule.Fingerprints) == 0 && len(rule.Tags) == 0 {
			return fmt.Errorf("suppression rule %q has no match criteria", rule.ID)
		}
	}
	outputSelection, err := config.ParseOutputFormat(cfg.Output.Format)
	if err != nil {
		return err
	}
	if outputSelection.JSON && strings.TrimSpace(cfg.Output.JSONOut) == "" {
		return fmt.Errorf("output format %q requires json_out: set output.json_out or pass --json-out so Snablr knows where to write the JSON report", cfg.Output.Format)
	}
	if outputSelection.HTML && strings.TrimSpace(cfg.Output.HTMLOut) == "" {
		return fmt.Errorf("output format %q requires html_out: set output.html_out or pass --html-out so Snablr knows where to write the HTML report", cfg.Output.Format)
	}
	return nil
}

func validateDiscoverConfig(scanCfg config.ScanConfig) error {
	authMode := normalizeLDAPAuthMode(scanCfg.AuthMode)
	if authMode != discovery.AuthModePassword && authMode != discovery.AuthModeKerberos {
		return fmt.Errorf("unsupported auth mode %q: use password or kerberos", scanCfg.AuthMode)
	}
	if len(scanCfg.Targets) == 0 && strings.TrimSpace(scanCfg.TargetsFile) == "" && scanCfg.NoLDAP {
		return fmt.Errorf("no targets available: provide --targets/--targets-file or allow LDAP discovery by removing --no-ldap")
	}
	needsLDAPCreds := (!scanCfg.NoLDAP && len(scanCfg.Targets) == 0 && strings.TrimSpace(scanCfg.TargetsFile) == "") || scanCfg.DiscoverDFS
	if needsLDAPCreds && authMode == discovery.AuthModePassword && strings.TrimSpace(scanCfg.Username) == "" {
		return fmt.Errorf("ldap discovery needs credentials: set scan.username in config or pass --username")
	}
	if needsLDAPCreds && authMode == discovery.AuthModePassword && scanCfg.Password == "" {
		return fmt.Errorf("ldap discovery needs credentials: set scan.password in config or pass --password")
	}
	return nil
}

func normalizeLDAPAuthMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return discovery.AuthModePassword
	}
	return mode
}

func RunRulesList(opts RulesOptions) error {
	_, _, manager, err := loadRuntime(opts.ConfigPath, opts.LogLevel, opts.RulesDirectory)
	if err != nil {
		return err
	}

	ruleset := manager.EnabledRules()
	sort.Slice(ruleset, func(i, j int) bool { return ruleset[i].ID < ruleset[j].ID })

	fmt.Printf("%-32s %-12s %-10s %-12s %s\n", "ID", "TYPE", "SEVERITY", "ACTION", "NAME")
	for _, rule := range ruleset {
		fmt.Printf("%-32s %-12s %-10s %-12s %s\n", rule.ID, rule.Type, rule.Severity, rule.Action, rule.Name)
	}
	return nil
}

func RunDiff(opts DiffOptions) error {
	if strings.TrimSpace(opts.OldPath) == "" {
		return fmt.Errorf("missing required flag --old: provide the baseline JSON report path")
	}
	if strings.TrimSpace(opts.NewPath) == "" {
		return fmt.Errorf("missing required flag --new: provide the current JSON report path")
	}

	previous, err := diff.LoadJSON(opts.OldPath)
	if err != nil {
		return err
	}
	current, err := diff.LoadJSON(opts.NewPath)
	if err != nil {
		return err
	}

	result := diff.Compare(previous.Findings, current.Findings)
	summary := result.Summary()

	fmt.Println("Snablr Diff Summary")
	fmt.Printf("New: %d\n", summary.New)
	fmt.Printf("Removed: %d\n", summary.Removed)
	fmt.Printf("Changed: %d\n", summary.Changed)
	fmt.Printf("Unchanged: %d\n", summary.Unchanged)

	printDiffSection := func(title string, findings []scanner.Finding) {
		if len(findings) == 0 {
			return
		}
		fmt.Printf("\n%s:\n", title)
		limit := len(findings)
		if limit > 10 {
			limit = 10
		}
		for _, finding := range findings[:limit] {
			fmt.Printf("- [%s] %s %s %s\n", strings.ToUpper(finding.Severity), finding.RuleID, outputPathForDiff(finding), strings.TrimSpace(finding.Match))
		}
		if len(findings) > limit {
			fmt.Printf("  ... %d more\n", len(findings)-limit)
		}
	}

	printDiffSection("New Findings", result.New)
	printDiffSection("Removed Findings", result.Removed)
	if len(result.Changed) > 0 {
		fmt.Println("\nChanged Findings:")
		limit := len(result.Changed)
		if limit > 10 {
			limit = 10
		}
		for _, changed := range result.Changed[:limit] {
			fmt.Printf("- [%s] %s %s fields=%s\n",
				strings.ToUpper(changed.Current.Severity),
				changed.Current.RuleID,
				outputPathForDiff(changed.Current),
				strings.Join(changed.ChangedFields, ","),
			)
		}
		if len(result.Changed) > limit {
			fmt.Printf("  ... %d more\n", len(result.Changed)-limit)
		}
	}

	return nil
}

func RunDiscover(ctx context.Context, opts DiscoverOptions) error {
	cfg, logger, err := loadConfigAndLogger(opts.ConfigPath, opts.LogLevel)
	if err != nil {
		return err
	}

	applyDiscoverOverrides(&cfg, opts)
	if err := promptForMissingPassword(&cfg, opts.PromptPassword, discoverNeedsPassword); err != nil {
		return err
	}
	if err := validateDiscoverConfig(cfg.Scan); err != nil {
		return err
	}

	result, err := discovery.Resolve(ctx, cfg.Scan, logger, nil)
	if err != nil {
		return err
	}

	fmt.Println("Snablr Discovery Summary")
	fmt.Printf("Targets loaded: %d\n", result.Stats.Loaded)
	fmt.Printf("Unique targets: %d\n", result.Stats.Unique)
	fmt.Printf("Reachable SMB hosts: %d\n", result.Stats.Reachable)
	fmt.Printf("Skipped hosts: %d\n", result.Stats.Skipped)

	if len(result.DiscoveredHosts) > 0 {
		fmt.Printf("\nLDAP hosts (%d):\n", len(result.DiscoveredHosts))
		limit := len(result.DiscoveredHosts)
		if limit > 20 {
			limit = 20
		}
		for _, host := range result.DiscoveredHosts[:limit] {
			name := strings.TrimSpace(host.DNSHostname)
			if name == "" {
				name = strings.TrimSpace(host.Hostname)
			}
			fmt.Printf("- %s", valueOrUnknown(name))
			if strings.TrimSpace(host.OperatingSystem) != "" {
				fmt.Printf("  os=%s", host.OperatingSystem)
			}
			if strings.TrimSpace(host.IP) != "" {
				fmt.Printf("  ip=%s", host.IP)
			}
			fmt.Println()
		}
		if len(result.DiscoveredHosts) > limit {
			fmt.Printf("  ... %d more\n", len(result.DiscoveredHosts)-limit)
		}
	}

	if len(result.DFSTargets) > 0 {
		fmt.Printf("\nDFS targets (%d):\n", len(result.DFSTargets))
		limit := len(result.DFSTargets)
		if limit > 20 {
			limit = 20
		}
		for _, target := range result.DFSTargets[:limit] {
			fmt.Printf("- namespace=%s target=%s/%s link=%s\n",
				valueOrUnknown(target.NamespacePath),
				valueOrUnknown(target.TargetServer),
				valueOrUnknown(target.TargetShare),
				valueOrUnknown(target.LinkPath),
			)
		}
		if len(result.DFSTargets) > limit {
			fmt.Printf("  ... %d more\n", len(result.DFSTargets)-limit)
		}
	}

	if len(result.ReachableTargets) > 0 {
		fmt.Printf("\nReachable targets (%d):\n", len(result.ReachableTargets))
		limit := len(result.ReachableTargets)
		if limit > 30 {
			limit = 30
		}
		for _, target := range result.ReachableTargets[:limit] {
			name := strings.TrimSpace(target.Hostname)
			if name == "" {
				name = strings.TrimSpace(target.IP)
			}
			fmt.Printf("- %s  source=%s\n", valueOrUnknown(name), valueOrUnknown(target.Source))
		}
		if len(result.ReachableTargets) > limit {
			fmt.Printf("  ... %d more\n", len(result.ReachableTargets)-limit)
		}
	}

	return nil
}

func RunRulesValidate(opts RulesOptions) error {
	cfg, logger, manager, err := loadRuntime(opts.ConfigPath, opts.LogLevel, opts.RulesDirectory)
	if err != nil {
		return err
	}

	issues := manager.Validate()
	if len(issues) == 0 {
		fmt.Printf("validated %d rule files, no issues found\n", len(manager.RuleFiles()))
		return nil
	}

	for _, issue := range issues {
		logger.Warnf("%s", issue.Error())
	}
	if cfg.Rules.FailOnInvalid {
		return fmt.Errorf("rule validation failed with %d issue(s)", len(issues))
	}
	return fmt.Errorf("rule validation reported %d issue(s)", len(issues))
}

func RunRulesShow(opts RulesShowOptions) error {
	if strings.TrimSpace(opts.ID) == "" {
		return fmt.Errorf("rule id is required: pass --id <rule-id> (run `snablr rules show --help` for usage)")
	}

	_, _, manager, err := loadRuntime(opts.ConfigPath, opts.LogLevel, opts.RulesDirectory)
	if err != nil {
		return err
	}

	for _, rule := range manager.Rules() {
		if rule.ID != opts.ID {
			continue
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rule)
	}
	return fmt.Errorf("rule %q not found", opts.ID)
}

func RunRulesTest(opts RulesTestOptions) error {
	if strings.TrimSpace(opts.RuleFile) == "" {
		return fmt.Errorf("rule file is required: pass --rule <rulefile> (run `snablr rules test --help` for an example)")
	}
	if strings.TrimSpace(opts.InputFile) == "" {
		return fmt.Errorf("input file is required: pass --input <file> (run `snablr rules test --help` for an example)")
	}

	cfg, logger, err := loadConfigAndLogger(opts.ConfigPath, opts.LogLevel)
	if err != nil {
		return err
	}

	summary, issues, err := rules.TestRuleFile(opts.RuleFile, opts.InputFile)
	if err != nil {
		return err
	}
	if len(issues) > 0 {
		for _, issue := range issues {
			logger.Warnf("%s", issue.Error())
		}
		return &ExitError{
			Code: 1,
			Err:  fmt.Errorf("rule validation failed with %d issue(s)", len(issues)),
		}
	}

	printRuleTestSummary(summary, opts.Verbose)
	if len(summary.Matches) > 0 {
		return &ExitError{
			Code: 2,
			Err:  fmt.Errorf("rule matched"),
		}
	}
	_ = cfg
	return nil
}

func RunRulesTestDir(opts RulesTestDirOptions) error {
	rulesDir := strings.TrimSpace(opts.RulesDirectory)
	if rulesDir == "" {
		cfg, _, err := loadConfigAndLogger(opts.ConfigPath, opts.LogLevel)
		if err != nil {
			return err
		}
		rulesDir = cfg.RulePaths()[0]
	}
	if strings.TrimSpace(opts.FixturesDir) == "" {
		return fmt.Errorf("fixtures directory is required: pass --fixtures <dir> (run `snablr rules test-dir --help` for an example)")
	}

	_, logger, err := loadConfigAndLogger(opts.ConfigPath, opts.LogLevel)
	if err != nil {
		return err
	}

	summary, issues, err := rules.TestRuleDirectory(rulesDir, opts.FixturesDir)
	if err != nil {
		return err
	}
	if len(issues) > 0 {
		for _, issue := range issues {
			logger.Warnf("%s", issue.Error())
		}
		return &ExitError{
			Code: 1,
			Err:  fmt.Errorf("rule validation failed with %d issue(s)", len(issues)),
		}
	}

	printRuleTestSummary(summary, opts.Verbose)
	if len(summary.Matches) > 0 {
		return &ExitError{
			Code: 2,
			Err:  fmt.Errorf("rule matched"),
		}
	}
	return nil
}

func outputPathForDiff(f scanner.Finding) string {
	if sharepoint.IsHost(f.Host) {
		return sharepoint.DisplayURL(f.Host, f.Share, f.FilePath)
	}
	path := strings.ReplaceAll(f.FilePath, "/", `\`)
	if strings.TrimSpace(f.Host) == "" && strings.TrimSpace(f.Share) == "" {
		return path
	}
	if path != "" && !strings.HasPrefix(path, `\`) {
		path = `\` + path
	}
	return fmt.Sprintf(`\\%s\%s%s`, valueOrUnknown(f.Host), valueOrUnknown(f.Share), path)
}

func valueOrUnknown(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	return value
}

func printRuleTestSummary(summary rules.TestSummary, verbose bool) {
	if len(summary.Matches) == 0 {
		fmt.Printf("No matches across %d file(s)\n", summary.FilesScanned)
		if verbose && summary.FilesSkipped > 0 {
			fmt.Printf("Skipped %d file(s) due to skip rules\n", summary.FilesSkipped)
		}
		return
	}

	for _, match := range summary.Matches {
		fmt.Printf("Rule: %s\n", match.RuleID)
		if verbose && match.RuleName != "" {
			fmt.Printf("Name: %s\n", match.RuleName)
		}
		fmt.Printf("File: %s\n", match.File)
		fmt.Printf("Match: %s\n", match.Match)
		if match.Snippet != "" {
			fmt.Printf("Snippet: %s\n", match.Snippet)
		}
		fmt.Println()
	}

	if verbose {
		fmt.Printf("Matched %d rule(s) across %d/%d file(s)\n", len(summary.Matches), summary.FilesMatched, summary.FilesScanned)
		if summary.FilesSkipped > 0 {
			fmt.Printf("Skipped %d file(s) due to skip rules\n", summary.FilesSkipped)
		}
	}
}

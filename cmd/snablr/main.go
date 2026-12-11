package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"snablr/internal/app"
	"snablr/internal/findings"
	"snablr/internal/ui"
	"snablr/internal/version"
)

func main() {
	if !isListSharesInvocation(os.Args[1:]) {
		ui.PrintBannerWithColor(os.Stdout, terminalColorEnabled(os.Stdout) && !hasNoColor(os.Args[1:]))
	}

	if len(os.Args) < 2 {
		printUsage()
		return
	}

	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(os.Args[2:])
	case "discover":
		err = runDiscover(os.Args[2:])
	case "diff":
		err = runDiff(os.Args[2:])
	case "find":
		err = runFind(os.Args[2:])
	case "benchmark":
		err = runBenchmark(os.Args[2:])
	case "eval":
		err = runEval(os.Args[2:])
	case "rules":
		err = runRules(os.Args[2:])
	case "dev":
		err = runDev(os.Args[2:])
	case "version":
		printVersion()
		return
	case "help", "-h", "--help":
		printHelp(os.Args[2:])
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		fmt.Fprintln(os.Stderr, "Run `snablr --help` to see the available commands and common examples.")
		fmt.Fprintln(os.Stderr)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		message := err.Error()
		if isListSharesInvocation(os.Args[1:]) && terminalColorEnabled(os.Stderr) {
			message = "\033[31m" + message + "\033[0m"
		}
		_, _ = os.Stderr.WriteString(message + "\n")
		var exitErr *app.ExitError
		if errors.As(err, &exitErr) && exitErr.Code != 0 {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}

func isListSharesInvocation(args []string) bool {
	if len(args) == 0 || args[0] != "scan" {
		return false
	}
	for _, arg := range args[1:] {
		if arg == "--list-shares" || arg == "--list-shares=true" {
			return true
		}
	}
	return false
}

func rejectRemovedScanOutputFlags(args []string) error {
	removed := map[string]string{
		"--output-format": "scan now creates RAW HTML automatically; use `snablr find --html PATH` or `--json PATH` for interpreted exports",
		"--json-out":      "scan no longer writes JSON directly; use `snablr find --json PATH` after scanning",
		"--html-out":      "scan now chooses a collision-safe RAW HTML filename; use `snablr find --html PATH` for Finder HTML",
		"--csv-out":       "scan no longer writes CSV directly; use Finder exports or the persisted SQLite database",
		"--md-out":        "scan no longer writes Markdown directly; use Finder exports or the persisted SQLite database",
		"--creds-out":     "scan no longer writes credential exports directly; use Finder and the persisted SQLite database",
	}
	for _, arg := range args {
		name := strings.TrimSpace(strings.SplitN(arg, "=", 2)[0])
		if message, ok := removed[name]; ok {
			return fmt.Errorf("%s is no longer supported by `snablr scan`: %s", name, message)
		}
	}
	return nil
}

func terminalColorEnabled(file *os.File) bool {
	if file == nil {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && strings.TrimSpace(os.Getenv("TERM")) != "dumb" && os.Getenv("NO_COLOR") == ""
}

func hasNoColor(args []string) bool {
	for _, arg := range args {
		if arg == "--no-color" || arg == "--no-color=true" {
			return true
		}
	}
	return false
}

func runDev(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printDeveloperUsage()
		return nil
	}
	switch args[0] {
	case "benchmark":
		return runBenchmarkNamed(args[1:], "dev benchmark")
	case "eval":
		return runEvalNamed(args[1:], "dev eval")
	case "rules":
		if len(args) == 1 || args[1] == "-h" || args[1] == "--help" || args[1] == "help" {
			printDeveloperRulesUsage()
			return nil
		}
		return runRules(args[1:])
	default:
		return fmt.Errorf("unknown dev command %q", args[0])
	}
}

func runFind(args []string) error {
	fs := flag.NewFlagSet("find", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printFindUsage() }
	dbPath := fs.String("db", "", "Path to an existing Snablr SQLite database")
	dbName := fs.String("dbname", "", "Alias for --db")
	scanID := fs.String("scan-id", "", "Persisted scan ID or display ID to export or browse")
	listID := fs.Bool("list-id", false, "List available persisted scan IDs without opening the TUI")
	htmlPath := fs.String("html", "", "Write the selected Finder projection as an HTML report")
	jsonPath := fs.String("json", "", "Write the selected Finder projection as JSON")
	credentialsPath := fs.String("credentials", "", "Write the scan's recovered secrets, values included, as a 0600 JSON file for PwnFlow")
	htmlOutCompat := fs.String("html-out", "", "Compatibility alias for --html")
	profileDir := fs.String("profile-dir", "", "Opt-in Finder CPU, heap, and allocation profiles")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *listID && (strings.TrimSpace(*htmlPath) != "" || strings.TrimSpace(*jsonPath) != "" || strings.TrimSpace(*htmlOutCompat) != "" || strings.TrimSpace(*scanID) != "" || strings.TrimSpace(*credentialsPath) != "") {
		return fmt.Errorf("--list-id cannot be combined with --html, --json, --html-out, --credentials, or --scan-id")
	}
	path, err := reconcileFinderDatabasePaths(*dbPath, *dbName)
	if err != nil {
		return err
	}
	if path == "" {
		path = app.DefaultSQLiteStatePath()
	}
	provider, err := findings.Open(path)
	if err != nil {
		return err
	}
	defer provider.Close()
	scans, err := provider.ListScans(context.Background())
	if err != nil {
		return err
	}
	if *listID {
		printScanIDs(os.Stdout, provider.Path(), scans)
		return nil
	}
	if len(scans) == 0 {
		fmt.Fprintf(os.Stdout, "No usable scan records found in %s.\n", provider.Path())
		return nil
	}
	if strings.TrimSpace(*htmlPath) == "" {
		*htmlPath = strings.TrimSpace(*htmlOutCompat)
	} else if strings.TrimSpace(*htmlOutCompat) != "" && filepath.Clean(*htmlPath) != filepath.Clean(*htmlOutCompat) {
		return fmt.Errorf("--html and --html-out must name the same export path")
	}
	if strings.TrimSpace(*credentialsPath) != "" {
		count, err := provider.ExportCredentials(context.Background(), *scanID, *credentialsPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Wrote %d recovered secrets to %s (0600). The file contains credential values: keep it with the engagement data.\n", count, *credentialsPath)
		if strings.TrimSpace(*htmlPath) == "" && strings.TrimSpace(*jsonPath) == "" {
			return nil
		}
	}
	if strings.TrimSpace(*htmlPath) != "" || strings.TrimSpace(*jsonPath) != "" {
		return provider.Export(context.Background(), findings.ExportOptions{ScanID: *scanID, HTMLPath: *htmlPath, JSONPath: *jsonPath})
	}
	return findings.RunWithOptions(context.Background(), provider, scans, os.Stdout, findings.RunOptions{ProfileDir: *profileDir, ScanID: *scanID})
}

func printScanIDs(w io.Writer, databasePath string, scans []findings.Scan) {
	if len(scans) == 0 {
		fmt.Fprintf(w, "No scans found in %s.\n", databasePath)
		return
	}
	fmt.Fprintln(w, "SCAN ID\tSTATUS\tSTARTED\tTARGET/DOMAIN\tMODE")
	for _, scan := range scans {
		targets := strings.TrimSpace(scan.Targets)
		if targets == "" {
			targets = "-"
		}
		started := "-"
		if !scan.Started.IsZero() {
			started = scan.Started.Format(time.RFC3339)
		}
		mode := strings.TrimSpace(scan.Mode)
		if mode == "" {
			mode = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", scan.ID, scan.Status, started, targets, mode)
	}
}

func reconcileFinderDatabasePaths(dbPath, dbName string) (string, error) {
	dbPath = strings.TrimSpace(dbPath)
	dbName = strings.TrimSpace(dbName)
	if dbPath == "" {
		return dbName, nil
	}
	if dbName == "" {
		return dbPath, nil
	}
	left, err := filepath.Abs(dbPath)
	if err != nil {
		return "", fmt.Errorf("resolve --db: %w", err)
	}
	right, err := filepath.Abs(dbName)
	if err != nil {
		return "", fmt.Errorf("resolve --dbname: %w", err)
	}
	if filepath.Clean(left) != filepath.Clean(right) {
		return "", fmt.Errorf("--db and --dbname must name the same SQLite database")
	}
	return dbPath, nil
}

func runScan(args []string) error {
	if err := rejectRemovedScanOutputFlags(args); err != nil {
		return err
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printScanUsage(fs) }

	configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
	targets := fs.String("targets", "", "Comma-separated target hosts")
	targetsFile := fs.String("targets-file", "", "Path to file containing target hosts")
	profile := fs.String("profile", "", "Scan profile: default, validation, or aggressive")
	authMode := fs.String("auth", "", "LDAP discovery authentication mode only: password or kerberos (default: password)")
	smbAuthMode := fs.String("smb-auth", "", "SMB authentication mode: password, ntlm-hash, kerberos, null, or guest (default: password)")
	ntHash := fs.String("nt-hash", "", "Precomputed 32-character NT hash for --smb-auth ntlm-hash")
	kerberosCCache := fs.String("kerberos-ccache", "", "Kerberos FILE credential cache path for LDAP/SMB GSSAPI auth; defaults to KRB5CCNAME")
	smbHostname := fs.String("smb-hostname", "", "Canonical SMB hostname for Kerberos SPN construction")
	smbSPN := fs.String("smb-spn", "", "Explicit SMB Kerberos service principal, for example cifs/fileserver.example.com")
	ldapSPN := fs.String("ldap-spn", "", "LDAP Kerberos service principal override, for example ldap/DIRECTORY01.TEST.LOCAL")

	var username string
	var password string
	var passwordFile string
	var passwordPrompt bool
	fs.StringVar(&username, "username", "", "Username for SMB and LDAP authentication")
	fs.StringVar(&username, "user", "", "Alias for --username")
	fs.StringVar(&password, "password", "", "Password for SMB and LDAP authentication")
	fs.StringVar(&password, "pass", "", "Alias for --password")
	fs.StringVar(&passwordFile, "password-file", "", "Read authentication password from a local file")
	fs.BoolVar(&passwordPrompt, "password-prompt", false, "Prompt securely for the authentication password")

	var shareFilters multiValueFlag
	var excludeShareFilters multiValueFlag
	var pathFilters multiValueFlag
	var excludePathFilters multiValueFlag
	fs.Var(&shareFilters, "share", "Limit scanning to a share name; may be repeated")
	fs.Var(&excludeShareFilters, "exclude-share", "Exclude a share name from scanning; may be repeated")
	fs.Var(&pathFilters, "path", "Limit scanning to a path prefix within a share; may be repeated")
	fs.Var(&excludePathFilters, "exclude-path", "Exclude a path prefix within a share; may be repeated")

	maxDepth := fs.Int("max-depth", 0, "Maximum directory depth to recurse within a share")
	domain := fs.String("domain", "", "Domain name override for LDAP discovery")
	rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
	var workerCount optionalIntFlag
	fs.Var(&workerCount, "worker-count", "Number of file scan workers (default 15 for SMB/file-server safety; higher values may increase load; 0 uses adaptive scaling)")
	lowMemory := fs.Bool("low-memory", false, "Use the reduced-memory scanner preset with bounded persistence queues and batches")
	maxFileSize := fs.Int64("max-file-size", 0, "Maximum file size in bytes to scan")
	noLDAP := fs.Bool("no-ldap", false, "Disable LDAP discovery when no explicit targets are supplied")
	dc := fs.String("dc", "", "Domain controller to use for LDAP discovery")
	baseDN := fs.String("base-dn", "", "LDAP base DN to use for discovery")
	discoverDFS := fs.Bool("discover-dfs", false, "Discover DFS namespaces and linked shares")
	prioritizeADShares := fs.Bool("prioritize-ad-shares", false, "Prioritize SYSVOL and NETLOGON shares during scan planning")
	onlyADShares := fs.Bool("only-ad-shares", false, "Only scan SYSVOL and NETLOGON shares")
	baseline := fs.String("baseline", "", "Path to a previous JSON scan result to compare against")
	seedManifest := fs.String("seed-manifest", "", "Path to a seeder manifest JSON file for in-report validation summary")
	validationMode := fs.Bool("validation-mode", false, "Enable diagnostic validation logging and summary output")
	maxScanTime := fs.String("max-scan-time", "", "Maximum total scan time, for example 30m or 2h")
	resume := fs.Bool("resume", false, "Resume from the authoritative Snablr scan database")
	sqliteStateFile := fs.String("sqlite-state-file", "", "Optional SQLite state file override (default: snablr.db in the output workspace)")
	dbName := fs.String("dbname", "", "SQLite database path for this scan; creates a missing database")
	flushDB := fs.String("flushdb", "", "Reset an existing validated Snablr SQLite database before a fresh scan")
	forceRescan := fs.Bool("force-rescan", false, "Ignore reusable completed objects in incremental state")
	listShares := fs.Bool("list-shares", false, "List readable shares accessible to the authenticated user and exit")
	skipReachability := fs.Bool("skip-reachability-check", false, "Skip TCP 445 reachability testing before scanning")
	reachabilityTimeout := fs.Int("reachability-timeout", 0, "Reachability timeout in seconds")
	smbTimeout := fs.Int("smb-timeout", 0, "Seconds an SMB operation may make no progress before it is abandoned (default 60)")
	noTUI := fs.Bool("no-tui", false, "Disable the Bubble Tea live console UI and use plain stdout console output")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors while preserving status text")
	noOutfile := fs.Bool("no-outfile", false, "Do not create the automatic RAW HTML report")
	helpAdvanced := fs.Bool("help-advanced", false, "Show the complete advanced scan flag reference and exit")
	scannedTargetsOut := fs.String("scanned-targets-out", "", "Path to sensitive scanned-target inventory export (default: scanned_targets.txt)")
	reportBackupArtifacts := fs.Bool("report-backup-artifacts", false, "Collect .bak, .wim, and .mtf file locations into a separate HTML/JSON backup artifact inventory section")
	logLevel := fs.String("log-level", "", "Log level: debug, info, warn, error")
	stealth := fs.Bool("stealth", false, "Lower the scan footprint: skip ADMIN$/C$/drive shares, one worker, random delays, no 445 sweep, sensitive files by name only (explicit flags override)")
	stealthReadSensitive := fs.Bool("stealth-read-sensitive", false, "In stealth mode, still open hives, ntds.dit, dumps, tickets and mailbox files")
	workstation := fs.String("workstation", "", "Client computer name sent in NTLM authentication (default: none)")
	nullSession := fs.Bool("null-session", false, "Log on anonymously (null session) with no user name or password; needs --targets or --targets-file")
	guest := fs.Bool("guest", false, "Log on as a guest: --username (default Guest) with an empty password; needs --targets or --targets-file")
	var sharePointSites multiValueFlag
	fs.Var(&sharePointSites, "sharepoint", "SharePoint site URL to scan through the REST API, for example http://intranet; may be repeated or comma-separated")
	discoverSharePoint := fs.Bool("discover-sharepoint", false, "Find SharePoint servers through AD DNS records, HTTP SPNs and computer names, confirm them over HTTP, and scan the sites their search lists")
	sharePointToken := fs.String("sharepoint-token", "", "SharePoint Online: an Entra ID refresh or access token, or @FILE to read it from a file (or set SNABLR_SHAREPOINT_TOKEN)")
	sharePointDeviceCode := fs.Bool("sharepoint-device-code", false, "SharePoint Online: sign in with a device code before the scan (works with MFA)")
	var sharePointVersions optionalIntFlag
	fs.Var(&sharePointVersions, "sharepoint-versions", "Earlier versions read per SharePoint file (default 5; 0 reads none)")
	shareWordlist := fs.String("share-wordlist", "", "File of share names a null or guest scan tries when a host refuses to list its shares (replaces the built-in list)")
	fileDelay := fs.String("file-delay", "", "Random delay before each share connection, directory listing and file open, for example 500ms-2s")
	hostDelay := fs.String("host-delay", "", "Random delay between hosts, for example 10s-60s")
	var wimEnabled optionalBoolFlag
	var wimAutoMaxSize optionalInt64Flag
	var wimAllowLarge optionalBoolFlag
	var wimMaxSize optionalInt64Flag
	var wimMaxMembers optionalIntFlag
	var wimMaxMemberBytes optionalInt64Flag
	var wimMaxTotalBytes optionalInt64Flag
	var wimMaxBinaryArtifacts optionalIntFlag
	var wimMaxBinaryBytes optionalInt64Flag
	var wimMaxSAMBytes optionalInt64Flag
	var wimMaxSYSTEMBytes optionalInt64Flag
	var wimMaxSECURITYBytes optionalInt64Flag
	var wimMaxNTDSBytes optionalInt64Flag
	var wimMaxImages optionalIntFlag
	fs.Var(&wimEnabled, "wim-enabled", "Enable or disable WIM inspection (overrides config)")
	fs.Var(&wimAutoMaxSize, "wim-auto-max-size", "Automatic WIM inspection size limit in bytes (overrides config)")
	fs.Var(&wimAllowLarge, "wim-allow-large", "Allow WIM inspection above the automatic size limit up to --wim-max-size (overrides config)")
	fs.Var(&wimMaxSize, "wim-max-size", "Maximum WIM size in bytes allowed for inspection (overrides config)")
	fs.Var(&wimMaxMembers, "wim-max-members", "Maximum number of targeted WIM members to inspect (overrides config)")
	fs.Var(&wimMaxMemberBytes, "wim-max-member-bytes", "Maximum bytes to inspect from a single extracted WIM member (overrides config)")
	fs.Var(&wimMaxTotalBytes, "wim-max-total-bytes", "Maximum total extracted WIM bytes to inspect per image (overrides config)")
	fs.Var(&wimMaxBinaryArtifacts, "wim-max-binary-artifacts", "Maximum binary WIM artifacts to extract per image (overrides config)")
	fs.Var(&wimMaxBinaryBytes, "wim-max-binary-bytes", "Maximum total binary WIM bytes to extract per image (overrides config)")
	fs.Var(&wimMaxSAMBytes, "wim-max-sam-bytes", "Maximum extracted SAM bytes (overrides config)")
	fs.Var(&wimMaxSYSTEMBytes, "wim-max-system-bytes", "Maximum extracted SYSTEM bytes (overrides config)")
	fs.Var(&wimMaxSECURITYBytes, "wim-max-security-bytes", "Maximum extracted SECURITY bytes (overrides config)")
	fs.Var(&wimMaxNTDSBytes, "wim-max-ntds-bytes", "Maximum extracted NTDS.DIT bytes (overrides config)")
	fs.Var(&wimMaxImages, "wim-max-images", "Maximum WIM image indexes to inspect (overrides config)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *helpAdvanced {
		printScanAdvancedUsage(fs)
		return nil
	}
	if err := resolveCredentialFreeMode(*nullSession, *guest, smbAuthMode); err != nil {
		return err
	}
	password, err := resolveCLIAuthPassword(password, passwordFile, passwordPrompt, false, fs, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	// Without an explicit password source the app prompts only once the
	// merged CLI and config settings show a password is actually needed.
	var promptPassword app.PasswordPrompt
	if !explicitPasswordSource(fs) {
		promptPassword = func() (string, error) { return readInteractivePassword(os.Stdin, os.Stderr) }
	}
	if fs.Lookup("dbname") != nil {
		seenDBName, seenFlushDB := false, false
		fs.Visit(func(flag *flag.Flag) {
			seenDBName = seenDBName || flag.Name == "dbname"
			seenFlushDB = seenFlushDB || flag.Name == "flushdb"
		})
		if seenDBName && strings.TrimSpace(*dbName) == "" {
			return fmt.Errorf("--dbname requires a non-empty SQLite database path")
		}
		if seenFlushDB && strings.TrimSpace(*flushDB) == "" {
			return fmt.Errorf("--flushdb requires an explicit SQLite database path")
		}
	}
	// Termination and hangup (timeout, kill, a closed terminal or SSH
	// session) stop the scan like Ctrl-C, so state is finalized and temporary
	// files are removed.
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	defer forwardHangupAsTermination()()
	return app.RunScan(ctx, app.ScanOptions{
		ConfigPath:                 *configPath,
		Targets:                    parseTargets(*targets),
		TargetsFile:                *targetsFile,
		Profile:                    *profile,
		AuthMode:                   *authMode,
		SMBAuth:                    *smbAuthMode,
		Username:                   username,
		Password:                   password,
		PromptPassword:             promptPassword,
		NTHash:                     *ntHash,
		KerberosCCache:             *kerberosCCache,
		SMBHostname:                *smbHostname,
		SMBSPN:                     *smbSPN,
		LDAPSPN:                    *ldapSPN,
		Share:                      append([]string{}, shareFilters...),
		ExcludeShare:               append([]string{}, excludeShareFilters...),
		Path:                       append([]string{}, pathFilters...),
		ExcludePath:                append([]string{}, excludePathFilters...),
		MaxDepth:                   *maxDepth,
		Domain:                     *domain,
		RulesDirectory:             *rulesDir,
		WorkerCount:                workerCount.ptr(),
		LowMemory:                  *lowMemory,
		MaxFileSize:                *maxFileSize,
		NoLDAP:                     *noLDAP,
		DomainController:           *dc,
		BaseDN:                     *baseDN,
		DiscoverDFS:                *discoverDFS,
		PrioritizeADShares:         *prioritizeADShares,
		OnlyADShares:               *onlyADShares,
		Baseline:                   *baseline,
		SeedManifest:               *seedManifest,
		ValidationMode:             *validationMode,
		MaxScanTime:                *maxScanTime,
		Resume:                     *resume,
		SQLiteStateFile:            *sqliteStateFile,
		DatabaseName:               *dbName,
		FlushDatabase:              *flushDB,
		ForceRescan:                *forceRescan,
		ListShares:                 *listShares,
		SkipReachabilityCheck:      *skipReachability,
		ReachabilityTimeoutSeconds: *reachabilityTimeout,
		SMBTimeoutSeconds:          *smbTimeout,
		NoOutfile:                  *noOutfile,
		NoTUI:                      *noTUI,
		NoColor:                    *noColor,
		ScannedTargetsOut:          *scannedTargetsOut,
		ReportBackupArtifacts:      *reportBackupArtifacts,
		WIMEnabled:                 wimEnabled.ptr(),
		WIMAutoMaxSize:             wimAutoMaxSize.ptr(),
		WIMAllowLarge:              wimAllowLarge.ptr(),
		WIMMaxSize:                 wimMaxSize.ptr(),
		WIMMaxMembers:              wimMaxMembers.ptr(),
		WIMMaxMemberBytes:          wimMaxMemberBytes.ptr(),
		WIMMaxTotalBytes:           wimMaxTotalBytes.ptr(),
		WIMMaxBinaryArtifacts:      wimMaxBinaryArtifacts.ptr(),
		WIMMaxBinaryBytes:          wimMaxBinaryBytes.ptr(),
		WIMMaxSAMBytes:             wimMaxSAMBytes.ptr(),
		WIMMaxSYSTEMBytes:          wimMaxSYSTEMBytes.ptr(),
		WIMMaxSECURITYBytes:        wimMaxSECURITYBytes.ptr(),
		WIMMaxNTDSBytes:            wimMaxNTDSBytes.ptr(),
		WIMMaxImages:               wimMaxImages.ptr(),
		LogLevel:                   *logLevel,
		Stealth:                    *stealth,
		StealthReadSensitive:       *stealthReadSensitive,
		Workstation:                *workstation,
		ShareWordlist:              *shareWordlist,
		SharePoint:                 splitSharePointSites(sharePointSites),
		SharePointVersions:         sharePointVersions.ptr(),
		DiscoverSharePoint:         *discoverSharePoint,
		SharePointToken:            *sharePointToken,
		SharePointDeviceCode:       *sharePointDeviceCode,
		FileDelay:                  *fileDelay,
		HostDelay:                  *hostDelay,
	})
}

// splitSharePointSites accepts repeated and comma-separated --sharepoint
// values.
func splitSharePointSites(values []string) []string {
	var sites []string
	for _, value := range values {
		for _, site := range strings.Split(value, ",") {
			if site = strings.TrimSpace(site); site != "" {
				sites = append(sites, site)
			}
		}
	}
	return sites
}

// resolveCredentialFreeMode turns --null-session and --guest into the SMB
// authentication mode they stand for.
func resolveCredentialFreeMode(nullSession, guest bool, smbAuthMode *string) error {
	if !nullSession && !guest {
		return nil
	}
	if nullSession && guest {
		return fmt.Errorf("--null-session and --guest cannot be used together")
	}
	mode := "null"
	name := "--null-session"
	if guest {
		mode, name = "guest", "--guest"
	}
	if current := strings.ToLower(strings.TrimSpace(*smbAuthMode)); current != "" && current != mode {
		return fmt.Errorf("%s cannot be combined with --smb-auth %s", name, *smbAuthMode)
	}
	*smbAuthMode = mode
	return nil
}

func runDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printDiscoverUsage(fs) }

	configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
	targets := fs.String("targets", "", "Comma-separated target hosts")
	targetsFile := fs.String("targets-file", "", "Path to file containing target hosts")
	authMode := fs.String("auth", "", "LDAP discovery authentication mode only: password or kerberos (default: password)")
	kerberosCCache := fs.String("kerberos-ccache", "", "Kerberos FILE credential cache path for LDAP GSSAPI auth; defaults to KRB5CCNAME")
	ldapSPN := fs.String("ldap-spn", "", "LDAP Kerberos service principal override, for example ldap/DIRECTORY01.TEST.LOCAL")

	var username string
	var password string
	var passwordFile string
	var passwordPrompt bool
	fs.StringVar(&username, "username", "", "Username for LDAP and reachability discovery")
	fs.StringVar(&username, "user", "", "Alias for --username")
	fs.StringVar(&password, "password", "", "Password for LDAP discovery")
	fs.StringVar(&password, "pass", "", "Alias for --password")
	fs.StringVar(&passwordFile, "password-file", "", "Read authentication password from a local file")
	fs.BoolVar(&passwordPrompt, "password-prompt", false, "Prompt securely for the authentication password")

	domain := fs.String("domain", "", "Domain name override for LDAP discovery")
	noLDAP := fs.Bool("no-ldap", false, "Disable LDAP discovery")
	dc := fs.String("dc", "", "Domain controller to use for LDAP discovery")
	baseDN := fs.String("base-dn", "", "LDAP base DN to use for discovery")
	discoverDFS := fs.Bool("discover-dfs", false, "Discover DFS namespaces and linked shares")
	skipReachability := fs.Bool("skip-reachability-check", false, "Skip TCP 445 reachability testing")
	reachabilityTimeout := fs.Int("reachability-timeout", 0, "Reachability timeout in seconds")
	logLevel := fs.String("log-level", "", "Log level: debug, info, warn, error")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	password, err := resolveCLIAuthPassword(password, passwordFile, passwordPrompt, false, fs, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	var promptPassword app.PasswordPrompt
	if !explicitPasswordSource(fs) {
		promptPassword = func() (string, error) { return readInteractivePassword(os.Stdin, os.Stderr) }
	}

	return app.RunDiscover(context.Background(), app.DiscoverOptions{
		ConfigPath:                 *configPath,
		Targets:                    parseTargets(*targets),
		TargetsFile:                *targetsFile,
		AuthMode:                   *authMode,
		Username:                   username,
		Password:                   password,
		PromptPassword:             promptPassword,
		KerberosCCache:             *kerberosCCache,
		LDAPSPN:                    *ldapSPN,
		Domain:                     *domain,
		NoLDAP:                     *noLDAP,
		DomainController:           *dc,
		BaseDN:                     *baseDN,
		DiscoverDFS:                *discoverDFS,
		SkipReachabilityCheck:      *skipReachability,
		ReachabilityTimeoutSeconds: *reachabilityTimeout,
		LogLevel:                   *logLevel,
	})
}

func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printDiffUsage(fs) }

	oldPath := fs.String("old", "", "Path to the baseline JSON report")
	newPath := fs.String("new", "", "Path to the current JSON report")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	return app.RunDiff(app.DiffOptions{
		OldPath: *oldPath,
		NewPath: *newPath,
	})
}

func runBenchmark(args []string) error {
	return runBenchmarkNamed(args, "benchmark")
}

func runBenchmarkNamed(args []string, commandName string) error {
	fs := flag.NewFlagSet(commandName, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printBenchmarkUsage(fs) }

	configPath := fs.String("config", "", "Path to the benchmark YAML config file")
	dataset := fs.String("dataset", "", "Path to the local benchmark dataset directory")
	rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
	outPath := fs.String("out", "", "Path to write the benchmark JSON report")
	logLevel := fs.String("log-level", "", "Log level override")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*configPath) == "" {
		return fmt.Errorf("benchmark config is required: pass --config <file> (run `snablr %s --help` for an example)", commandName)
	}

	return app.RunBenchmark(context.Background(), app.BenchmarkOptions{
		ConfigPath:     *configPath,
		Dataset:        *dataset,
		RulesDirectory: *rulesDir,
		OutPath:        *outPath,
		LogLevel:       *logLevel,
	})
}

func runEval(args []string) error {
	return runEvalNamed(args, "eval")
}

func runEvalNamed(args []string, commandName string) error {
	fs := flag.NewFlagSet(commandName, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { printEvalUsage(fs) }

	configPath := fs.String("config", "configs/config.yaml", "Path to the Snablr YAML config file")
	dataset := fs.String("dataset", "", "Path to the local evaluation dataset directory")
	labelsPath := fs.String("labels", "", "Path to the labels YAML or JSON file")
	rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
	outPath := fs.String("out", "", "Path to write the evaluation JSON report")
	logLevel := fs.String("log-level", "", "Log level override")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	return app.RunEval(context.Background(), app.EvalOptions{
		ConfigPath:     *configPath,
		Dataset:        *dataset,
		LabelsPath:     *labelsPath,
		RulesDirectory: *rulesDir,
		OutPath:        *outPath,
		LogLevel:       *logLevel,
	})
}

func runRules(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printRulesUsage()
		return nil
	}

	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printRulesListUsage(fs) }
		configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
		rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
		logLevel := fs.String("log-level", "", "Log level override")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		return app.RunRulesList(app.RulesOptions{
			ConfigPath:     *configPath,
			RulesDirectory: *rulesDir,
			LogLevel:       *logLevel,
		})
	case "validate":
		fs := flag.NewFlagSet("rules validate", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printRulesValidateUsage(fs) }
		configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
		rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
		logLevel := fs.String("log-level", "", "Log level override")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		return app.RunRulesValidate(app.RulesOptions{
			ConfigPath:     *configPath,
			RulesDirectory: *rulesDir,
			LogLevel:       *logLevel,
		})
	case "show":
		fs := flag.NewFlagSet("rules show", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printRulesShowUsage(fs) }
		configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
		rulesDir := fs.String("rules-directory", "", "Directory containing YAML rules")
		logLevel := fs.String("log-level", "", "Log level override")
		id := fs.String("id", "", "Rule ID to display")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		return app.RunRulesShow(app.RulesShowOptions{
			RulesOptions: app.RulesOptions{
				ConfigPath:     *configPath,
				RulesDirectory: *rulesDir,
				LogLevel:       *logLevel,
			},
			ID: *id,
		})
	case "test":
		fs := flag.NewFlagSet("rules test", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printRulesTestUsage(fs) }
		configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
		logLevel := fs.String("log-level", "", "Log level override")
		ruleFile := fs.String("rule", "", "Path to a YAML rule file")
		inputFile := fs.String("input", "", "Path to an input file")
		verbose := fs.Bool("verbose", false, "Show verbose output including snippets")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		return app.RunRulesTest(app.RulesTestOptions{
			RulesOptions: app.RulesOptions{
				ConfigPath: *configPath,
				LogLevel:   *logLevel,
			},
			RuleFile:  *ruleFile,
			InputFile: *inputFile,
			Verbose:   *verbose,
		})
	case "test-dir":
		fs := flag.NewFlagSet("rules test-dir", flag.ContinueOnError)
		fs.SetOutput(os.Stdout)
		fs.Usage = func() { printRulesTestDirUsage(fs) }
		configPath := fs.String("config", "configs/config.yaml", "Path to the YAML config file")
		rulesDir := fs.String("rules", "", "Directory containing YAML rules")
		fixturesDir := fs.String("fixtures", "", "Directory containing fixture files")
		logLevel := fs.String("log-level", "", "Log level override")
		verbose := fs.Bool("verbose", false, "Show verbose output including snippets")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		return app.RunRulesTestDir(app.RulesTestDirOptions{
			RulesOptions: app.RulesOptions{
				ConfigPath:     *configPath,
				RulesDirectory: *rulesDir,
				LogLevel:       *logLevel,
			},
			FixturesDir: *fixturesDir,
			Verbose:     *verbose,
		})
	default:
		printRulesUsage()
		return fmt.Errorf("unknown rules subcommand %q", args[0])
	}
}

// forwardHangupAsTermination passes a hangup on to the process as SIGTERM,
// so it ends the scan the way termination does. The live TUI quits on
// SIGTERM but not on a hangup; without this it would keep waiting for a
// terminal that is gone. The returned function stops forwarding.
func forwardHangupAsTermination() func() {
	hangup := make(chan os.Signal, 1)
	stop := make(chan struct{})
	signal.Notify(hangup, syscall.SIGHUP)
	go func() {
		select {
		case <-hangup:
			if self, err := os.FindProcess(os.Getpid()); err == nil {
				_ = self.Signal(syscall.SIGTERM)
			}
		case <-stop:
		}
	}()
	return func() {
		signal.Stop(hangup)
		close(stop)
	}
}

func parseTargets(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func printHelp(args []string) {
	if len(args) == 0 {
		printUsage()
		return
	}

	switch args[0] {
	case "scan":
		helpArgs := append([]string{}, args[1:]...)
		if len(helpArgs) == 0 {
			helpArgs = []string{"--help"}
		}
		_ = runScan(helpArgs)
	case "discover":
		printDiscoverUsage(flag.NewFlagSet("discover", flag.ContinueOnError))
	case "rules":
		printRulesUsage()
	case "diff":
		printDiffUsage(flag.NewFlagSet("diff", flag.ContinueOnError))
	case "benchmark":
		printBenchmarkUsage(flag.NewFlagSet("benchmark", flag.ContinueOnError))
	case "eval":
		printEvalUsage(flag.NewFlagSet("eval", flag.ContinueOnError))
	case "version":
		printVersionUsage()
	case "dev":
		printDeveloperUsage()
	case "find":
		printFindUsage()
	default:
		printUsage()
	}
}

func printUsage() {
	section("Snablr", "SMB Share Triage Tool")
	fmt.Printf("Build: %s\n\n", version.String())
	fmt.Println("Usage:")
	fmt.Println("  snablr <command> [options]")
	fmt.Println()
	section("Operator commands", "")
	commandLine("scan", "Scan SMB shares for evidence and credentials")
	commandLine("discover", "Discover targets, shares, and reachability")
	commandLine("diff", "Compare two JSON scan results")
	commandLine("find", "Browse persisted findings offline from SQLite")
	commandLine("version", "Show version, commit, and build metadata")
	commandLine("help", "Show command-specific help")
	fmt.Println()
	section("Developer tools", "")
	commandLine("dev", "Run benchmarks, evaluations, and rule tooling")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  Basic domain scan:")
	fmt.Println("    snablr scan --targets HOST --domain DOMAIN --username USER --password 'PASSWORD'")
	fmt.Println()
	fmt.Println("  Recommended — scan with HTML report:")
	fmt.Println("    snablr scan --targets HOST --domain DOMAIN --username USER --password 'PASSWORD'")
	fmt.Println()
	fmt.Println("  Automatic domain discovery:")
	fmt.Println("    snablr scan --domain DOMAIN --username USER --password 'PASSWORD'")
	fmt.Println()
	fmt.Println("Run `snablr scan --help` for common scan options.")
	fmt.Println("Run `snablr scan --help-advanced` for the complete scan reference.")
	fmt.Println("Run `snablr dev --help` for developer tools.")
	fmt.Println()
	fmt.Println("Authorized use only. Assess systems and data only with explicit permission.")
}

func printFindUsage() {
	section("Usage", "snablr find [options]")
	printHelpParagraph("Browse persisted Snablr findings and evidence without contacting SMB targets.")
	printHelpLine("--db PATH", "Open an existing SQLite database instead of the default snablr.db", 30)
	printHelpLine("--dbname PATH", "Alias for --db; cannot conflict with --db", 30)
	printHelpLine("--scan-id ID", "Select a persisted scan for deterministic browsing or export", 30)
	printHelpLine("--list-id", "List persisted scan IDs without loading findings or opening the TUI", 30)
	printHelpLine("--html PATH", "Export the complete interpreted Finder scope as HTML", 30)
	printHelpLine("--json PATH", "Export the complete interpreted Finder scope as JSON", 30)
	printHelpLine("--html-out PATH", "Compatibility alias for --html", 30)
	printHelpLine("--credentials PATH", "Write recovered secrets WITH values as 0600 JSON (PwnFlow Credential Correlation input)", 30)
	printHelpLine("--profile-dir PATH", "Write opt-in Finder CPU, heap, allocation, and stage profiles", 30)
	fmt.Println()
	printHelpParagraph("Example: snablr find --db scan.db --list-id")
	printHelpParagraph("If both database flags are supplied they must name the same file. If omitted, Snablr checks the same default database path used by scan.")
}

func printScanUsage(fs *flag.FlagSet) {
	section("Usage", "snablr scan [options]")
	printHelpParagraph("Scans authorized SMB targets, persists evidence in SQLite, and writes a RAW HTML report unless --no-outfile is used.")
	printHelpParagraph("Use --list-shares to authenticate and enumerate readable shares without scanning files.")
	fmt.Println()
	for _, group := range scanHelpGroups(false) {
		printFlagGroup(fs, group)
	}
	fmt.Println("Examples:")
	printHelpParagraph("  snablr scan --targets HOST --username USER --password '<password>'")
	printHelpParagraph("  snablr scan --targets HOST --share Finance --path Reports/")
	printHelpParagraph("  snablr scan --targets HOST --username USER --password '<password>' --force-rescan")
	fmt.Println()
	printHelpParagraph("Run `snablr scan --help-advanced` for all flags, including Kerberos, diagnostics, and WIM controls.")
	printHelpParagraph("Ctrl-C marks SQLite state interrupted and finalizes explicitly selected reports.")
}

type scanHelpGroup struct {
	Title string
	Flags []string
}

func scanHelpGroups(advanced bool) []scanHelpGroup {
	groups := []scanHelpGroup{
		{Title: "Target and scope", Flags: []string{"targets", "targets-file", "share", "path", "exclude-share", "exclude-path"}},
		{Title: "Authentication", Flags: []string{"username", "password", "user", "pass", "auth", "smb-auth", "domain", "dc", "no-ldap", "list-shares"}},
		{Title: "Without credentials", Flags: []string{"null-session", "guest", "share-wordlist"}},
		{Title: "SharePoint", Flags: []string{"sharepoint", "discover-sharepoint", "sharepoint-versions", "sharepoint-device-code", "sharepoint-token"}},
		{Title: "Persistence and execution", Flags: []string{"resume", "force-rescan", "sqlite-state-file", "dbname", "flushdb", "worker-count", "low-memory", "max-scan-time"}},
		{Title: "Output", Flags: []string{"no-outfile", "scanned-targets-out", "no-tui", "no-color"}},
		{Title: "Stealth", Flags: []string{"stealth", "workstation", "file-delay", "host-delay", "stealth-read-sensitive"}},
	}
	if !advanced {
		return groups
	}
	return append(groups,
		scanHelpGroup{Title: "Discovery and scheduling", Flags: []string{"config", "profile", "max-depth", "max-file-size", "rules-directory", "base-dn", "discover-dfs", "prioritize-ad-shares", "only-ad-shares", "skip-reachability-check", "reachability-timeout", "smb-timeout"}},
		scanHelpGroup{Title: "Authentication overrides", Flags: []string{"nt-hash", "kerberos-ccache", "smb-hostname", "smb-spn", "ldap-spn"}},
		scanHelpGroup{Title: "Comparison and diagnostics", Flags: []string{"baseline", "seed-manifest", "validation-mode", "report-backup-artifacts", "log-level"}},
		scanHelpGroup{Title: "WIM inspection", Flags: []string{"wim-enabled", "wim-auto-max-size", "wim-allow-large", "wim-max-size", "wim-max-members", "wim-max-member-bytes", "wim-max-total-bytes", "wim-max-binary-artifacts", "wim-max-binary-bytes", "wim-max-sam-bytes", "wim-max-system-bytes", "wim-max-security-bytes", "wim-max-ntds-bytes", "wim-max-images"}},
	)
}

func printFlagGroup(fs *flag.FlagSet, group scanHelpGroup) {
	section(group.Title, "")
	for _, name := range group.Flags {
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		valueName, usage := flag.UnquoteUsage(f)
		label := "--" + name
		if valueName != "" {
			label += " " + valueName
		}
		printHelpLine(label, usage, 30)
	}
	fmt.Println()
}

func printScanAdvancedUsage(fs *flag.FlagSet) {
	section("Usage", "snablr scan --help-advanced")
	fmt.Println("Complete scan flag reference. Defaults and scanner behavior are unchanged.")
	fmt.Println()
	for _, group := range scanHelpGroups(true) {
		printFlagGroup(fs, group)
	}
	fmt.Println("Ctrl-C marks SQLite state interrupted and finalizes explicitly selected reports.")
}

func printDeveloperUsage() {
	section("Usage", "snablr dev <command> [options]")
	fmt.Println("Developer and rule-author tooling built on the existing Snablr implementations.")
	fmt.Println()
	section("Commands", "")
	commandLine("benchmark", "Measure scan performance on a local dataset")
	commandLine("eval", "Compare findings against labeled local data")
	commandLine("rules", "List, validate, inspect, and test rules")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  snablr dev benchmark --config examples/eval/benchmark.yaml --out benchmark.json")
	fmt.Println("  snablr dev eval --dataset examples/eval/dataset --labels examples/eval/labels.yaml --out eval.json")
	fmt.Println("  snablr dev rules test --rule configs/rules/default/content.yml --input testdata/rules/fixtures/content/password-assignment.conf")
	fmt.Println()
	fmt.Println("Compatibility aliases remain available as `snablr benchmark`, `snablr eval`, and `snablr rules`.")
}

func printDeveloperRulesUsage() {
	section("Usage", "snablr dev rules <subcommand> [options]")
	fmt.Println("Rule inspection and fixture testing using the existing rules engine.")
	fmt.Println()
	section("Subcommands", "")
	commandLine("list", "List enabled rules")
	commandLine("validate", "Validate rule files and regular expressions")
	commandLine("show", "Show one rule by ID")
	commandLine("test", "Test one rule against one input file")
	commandLine("test-dir", "Test a rules directory against fixtures")
	fmt.Println()
	fmt.Println("The compatibility alias `snablr rules` remains available.")
}

func section(title, detail string) {
	if detail == "" {
		fmt.Println(colorText(title, "32"))
		return
	}
	fmt.Printf("%s: %s\n", colorText(title, "32"), detail)
}

func commandLine(name, description string) {
	printHelpLine(name, description, 12)
}

func printHelpLine(label, description string, labelWidth int) {
	width := helpWidth()
	labelWidth = minInt(labelWidth, maxInt(12, width/2))
	if len([]rune(label)) > labelWidth || len([]rune(label))+4 >= width {
		fmt.Printf("  %s\n", colorText(label, "36"))
		for _, line := range wrapHelpText(description, maxInt(10, width-4)) {
			fmt.Printf("    %s\n", line)
		}
		return
	}
	lines := wrapHelpText(description, maxInt(10, width-labelWidth-4))
	if len(lines) == 0 {
		fmt.Printf("  %s\n", colorText(label, "36"))
		return
	}
	fmt.Printf("  %-*s %s\n", labelWidth, colorText(label, "36"), lines[0])
	for _, line := range lines[1:] {
		fmt.Printf("  %-*s %s\n", labelWidth, "", line)
	}
}

func printHelpParagraph(value string) {
	for _, line := range wrapHelpText(strings.TrimSpace(value), helpWidth()) {
		fmt.Println(line)
	}
}

func helpWidth() int {
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && value >= 40 {
		return value
	}
	return 100
}

func wrapHelpText(value string, width int) []string {
	words := strings.Fields(value)
	if len(words) == 0 {
		return nil
	}
	lines := []string{""}
	for _, word := range words {
		current := lines[len(lines)-1]
		if current == "" {
			lines[len(lines)-1] = word
			continue
		}
		if len([]rune(current))+1+len([]rune(word)) <= width {
			lines[len(lines)-1] = current + " " + word
			continue
		}
		lines = append(lines, word)
	}
	return lines
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func colorText(value, code string) string {
	if !terminalColorEnabled(os.Stdout) || hasNoColor(os.Args[1:]) {
		return value
	}
	return "\033[" + code + "m" + value + "\033[0m"
}

func printDiscoverUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr discover [options]")
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Collects targets from explicit input, LDAP, DFS, and TCP 445 reachability checks without")
	fmt.Println("  starting an SMB file scan.")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  snablr discover --username USER --password '<password>'")
	fmt.Println("  snablr discover --targets FILE01.TEST.LOCAL,FILE02.TEST.LOCAL --skip-reachability-check")
	fmt.Println("  snablr discover --discover-dfs --domain TEST.LOCAL --dc DIRECTORY01.TEST.LOCAL --username USER --password '<password>'")
	fmt.Println("  KRB5CCNAME=FILE:krb5cc_TEST snablr discover --auth kerberos --domain TEST.LOCAL --dc DIRECTORY01.TEST.LOCAL")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printDiffUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr diff --old results-old.json --new results-new.json")
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Compares two Snablr JSON reports and summarizes new, removed, changed, and unchanged findings.")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  snablr diff --old baseline.json --new current.json")
	fmt.Println("  snablr diff --old weekly-results.json --new latest-results.json")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printBenchmarkUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Printf("  snablr %s --config <file> [options]\n", fs.Name())
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Runs Snablr against an authorized local dataset and records scan duration, time to first")
	fmt.Println("  finding, files visited/read, grouped findings, and high-confidence findings.")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  snablr %s --config examples/eval/benchmark.yaml --out benchmark.json\n", fs.Name())
	fmt.Printf("  snablr %s --config examples/eval/benchmark.yaml --dataset examples/eval/dataset\n", fs.Name())
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printEvalUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Printf("  snablr %s --dataset <dir> --labels <file> [options]\n", fs.Name())
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Scans an authorized local dataset, compares findings to labels, and reports precision-like,")
	fmt.Println("  recall-like, noisy findings, duplicate findings, and missed rule candidates.")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  snablr %s --dataset examples/eval/dataset --labels examples/eval/labels.yaml --out eval.json\n", fs.Name())
	fmt.Printf("  snablr %s --dataset examples/eval/dataset --labels examples/eval/labels.yaml --rules-directory configs/rules/default\n", fs.Name())
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printRulesUsage() {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules <subcommand> [options]")
	fmt.Println()
	fmt.Println("Subcommands:")
	fmt.Println("  list       List enabled rules")
	fmt.Println("  validate   Validate rule files and regexes")
	fmt.Println("  show       Show one rule by ID")
	fmt.Println("  test       Test one rule file against one input file")
	fmt.Println("  test-dir   Test a rules directory against fixture files")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  snablr rules list")
	fmt.Println("  snablr rules validate --config configs/config.yaml")
	fmt.Println("  snablr rules show --id content.synthetic_password")
	fmt.Println("  snablr rules test --rule configs/rules/default/content.yml --input testdata/rules/fixtures/content/password-assignment.conf --verbose")
	fmt.Println("  snablr rules test-dir --rules configs/rules/default --fixtures testdata/rules/fixtures --verbose")
}

func printRulesListUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules list [options]")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printRulesValidateUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules validate [options]")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printRulesShowUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules show --id RULE_ID [options]")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printRulesTestUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules test --rule <rulefile> --input <file> [options]")
	fmt.Println()
	fmt.Println("Example:")
	fmt.Println("  snablr rules test --rule configs/rules/default/content.yml --input testdata/rules/fixtures/content/password-assignment.conf --verbose")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printRulesTestDirUsage(fs *flag.FlagSet) {
	fmt.Println("Usage:")
	fmt.Println("  snablr rules test-dir --rules <dir> --fixtures <dir> [options]")
	fmt.Println()
	fmt.Println("Example:")
	fmt.Println("  snablr rules test-dir --rules configs/rules/default --fixtures testdata/rules/fixtures --verbose")
	fmt.Println()
	fmt.Println("Flags:")
	fs.PrintDefaults()
}

func printVersionUsage() {
	fmt.Println("Usage:")
	fmt.Println("  snablr version")
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Shows version, commit, and build date metadata embedded at build time.")
	fmt.Println()
	fmt.Println("If version metadata is missing, build with `make build` or use a release binary.")
}

func printVersion() {
	fmt.Println(version.String())
}

type multiValueFlag []string

func (m *multiValueFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiValueFlag) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	*m = append(*m, value)
	return nil
}

type optionalBoolFlag struct {
	set   bool
	value bool
}

func (f *optionalBoolFlag) String() string {
	if f == nil || !f.set {
		return ""
	}
	return fmt.Sprintf("%t", f.value)
}

func (f *optionalBoolFlag) Set(value string) error {
	f.set = true
	if strings.TrimSpace(value) == "" {
		f.value = true
		return nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return err
	}
	f.value = parsed
	return nil
}

func (f *optionalBoolFlag) IsBoolFlag() bool { return true }

func (f *optionalBoolFlag) ptr() *bool {
	if f == nil || !f.set {
		return nil
	}
	value := f.value
	return &value
}

type optionalInt64Flag struct {
	set   bool
	value int64
}

func (f *optionalInt64Flag) String() string {
	if f == nil || !f.set {
		return ""
	}
	return strconv.FormatInt(f.value, 10)
}

func (f *optionalInt64Flag) Set(value string) error {
	parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return err
	}
	f.set = true
	f.value = parsed
	return nil
}

func (f *optionalInt64Flag) ptr() *int64 {
	if f == nil || !f.set {
		return nil
	}
	value := f.value
	return &value
}

type optionalIntFlag struct {
	set   bool
	value int
}

func (f *optionalIntFlag) String() string {
	if f == nil || !f.set {
		return ""
	}
	return strconv.Itoa(f.value)
}

func (f *optionalIntFlag) Set(value string) error {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return err
	}
	f.set = true
	f.value = parsed
	return nil
}

func (f *optionalIntFlag) ptr() *int {
	if f == nil || !f.set {
		return nil
	}
	value := f.value
	return &value
}

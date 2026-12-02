package app

import (
	"context"
	"strings"
	"time"

	"snablr/internal/config"
	"snablr/internal/scanner"
	"snablr/internal/sharepoint"
	"snablr/internal/smb"
	"snablr/internal/state"
	"snablr/pkg/logx"
)

// credentialFreeLogonFor names the logon of a null-session or guest scan of
// host; SharePoint is read with anonymous HTTP requests rather than a
// session.
func credentialFreeLogonFor(host string, scan config.ScanConfig) string {
	logon := credentialFreeLogon(scan)
	if logon == "null session" && sharepoint.IsHost(host) {
		return "anonymous request (no credentials)"
	}
	return logon
}

// credentialFreeLogon names the logon of a null-session or guest scan, or
// returns "" for a scan with credentials.
func credentialFreeLogon(scan config.ScanConfig) string {
	switch smb.AuthMode(strings.ToLower(strings.TrimSpace(scan.SMBAuth))) {
	case smb.AuthModeNull:
		return "null session"
	case smb.AuthModeGuest:
		return "guest logon"
	default:
		return ""
	}
}

// clientSessionKind reports how the server granted the session, when the
// client knows.
func clientSessionKind(client scanClient) string {
	if kind, ok := client.(interface{ SessionKind() string }); ok {
		return kind.SessionKind()
	}
	return ""
}

// credentialFreeShareOrigin describes how a share was found. A share named
// with --share is reported as named even when the host also listed it.
func credentialFreeShareOrigin(origin, share string, scan config.ScanConfig) string {
	if shareExplicitlyRequested(share, scan) && !strings.HasPrefix(origin, "named") {
		return "named with --share"
	}
	return origin
}

// guessShareCandidates tries the guessed share names of a null-session or
// guest scan on a host that refused to list its shares. tried is the number
// of names tried; zero means the scan does not guess here (credentials, no
// names, or a listing failure other than access denied).
func guessShareCandidates(client any, scan config.ScanConfig, listErr error) ([]smb.ShareInfo, []string, int, error) {
	if !smb.IsPermissionError(listErr) {
		return nil, nil, 0, nil
	}
	names, err := shareGuessNames(scan)
	if err != nil || len(names) == 0 {
		return nil, nil, 0, err
	}
	lister, ok := client.(filteredShareLister)
	if !ok {
		return nil, nil, 0, nil
	}
	opts := shareListOptions(scan)
	opts.Names = names
	shares, skipped, err := lister.ListSharesFiltered(opts)
	if err != nil {
		return nil, nil, len(names), err
	}
	return shares, skipped, len(names), nil
}

// emitShareFinding hands a share-level finding to the worker pool, whose
// collector writes it like any file finding. Like the sensitive folder
// summaries it holds a pending slot in the share's progress until written.
func emitShareFinding(ctx context.Context, jobs chan<- scanner.Job, finding scanner.Finding, stateManager *state.Manager, logger *logx.Logger) error {
	meta := scanner.FileMetadata{
		Host: finding.Host, Share: finding.Share, FilePath: finding.FilePath,
		ShareDescription: finding.ShareDescription, ShareType: finding.ShareType,
		SharePriority: finding.SharePriority, SharePriorityReason: finding.SharePriorityReason,
		Source: finding.Source, IsDir: true,
	}
	if logger != nil {
		logger.Infof("%s/%s: %s (%s)", finding.Host, finding.Share, finding.RuleName, finding.Match)
	}
	job := scanner.Job{Metadata: meta, Findings: []scanner.Finding{finding}}
	if stateManager != nil {
		stateManager.AddPendingFiles(finding.Host, finding.Share, 1)
		job.OnComplete = func(_ scanner.FileMetadata, _ scanner.Evaluation, err error) {
			stateManager.RecordFileResultInMemory(finding.Host, finding.Share, "", 0, time.Time{}, err == nil)
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case jobs <- job:
		return nil
	}
}

// logCredentialFreeSummary states how a null-session or guest scan logs on
// and finds shares.
func logCredentialFreeSummary(scan config.ScanConfig, logger *logx.Logger) {
	logon := credentialFreeLogon(scan)
	if logon == "" || logger == nil {
		return
	}
	if strings.EqualFold(strings.TrimSpace(scan.SMBAuth), string(smb.AuthModeGuest)) {
		user := strings.TrimSpace(scan.Username)
		if user == "" {
			user = smb.DefaultGuestUser
		}
		logger.Infof("authentication: guest logon as %q with an empty password; every readable share is reported", user)
	} else {
		logger.Infof("authentication: null session (no user name or password); every readable share is reported")
	}
	switch {
	case len(scan.Share) > 0:
		logger.Infof("shares a host refuses to list: the --share names are connected to directly")
	case strings.TrimSpace(scan.ShareWordlist) != "":
		logger.Infof("shares a host refuses to list: names from %s are tried", scan.ShareWordlist)
	case scan.Stealth:
		logger.Infof("shares a host refuses to list: not guessed in stealth mode (pass --share or --share-wordlist)")
	default:
		logger.Infof("shares a host refuses to list: %d built-in share names are tried", len(builtinShareGuesses))
	}
	if scan.Stealth && strings.EqualFold(strings.TrimSpace(scan.SMBAuth), string(smb.AuthModeNull)) {
		logger.Warnf("stealth: null sessions are logged as ANONYMOUS LOGON (event 4624) on every host and are often alerted on")
	}
}

// emitSharePointExposures reports a SharePoint site's anonymous access and
// broad permission grants as share-level findings.
func emitSharePointExposures(ctx context.Context, jobs chan<- scanner.Job, exposures []sharepoint.Exposure, base scanner.FileMetadata, stateManager *state.Manager, logger *logx.Logger) error {
	for _, exposure := range exposures {
		if err := emitShareFinding(ctx, jobs, scanner.SharePointExposureFinding(base, exposure), stateManager, logger); err != nil {
			return err
		}
	}
	return nil
}

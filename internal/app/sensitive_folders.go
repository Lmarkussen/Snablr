package app

import (
	"context"
	"strings"
	"time"

	"snablr/internal/discovery"
	"snablr/internal/planner"
	"snablr/internal/scanner"
	"snablr/internal/smb"
	"snablr/internal/state"
	"snablr/pkg/logx"
)

// sensitiveFolderBase is the host and share context of a share's sensitive
// folder summaries.
func sensitiveFolderBase(host, share string, plan planner.PlannedTarget, shares map[string]smb.ShareInfo, hasDFSHint bool, dfsHint discovery.DFSTarget) scanner.FileMetadata {
	info := shares[strings.ToLower(strings.TrimSpace(share))]
	meta := scanner.FileMetadata{
		Host: host, Share: share, ShareDescription: info.Description, ShareType: info.Type,
		SharePriority: plan.Priority, SharePriorityReason: plan.Reason, Source: plan.Source,
		FromSYSVOL: strings.EqualFold(share, "SYSVOL"), FromNETLOGON: strings.EqualFold(share, "NETLOGON"),
	}
	if hasDFSHint {
		meta.Source = "dfs"
		meta.DFSNamespacePath = dfsHint.NamespacePath
		meta.DFSLinkPath = dfsHint.LinkPath
	}
	return meta
}

// emitSensitiveFolderSummaries hands a completed share walk's folder
// summaries to the worker pool, whose collector writes them like any file
// finding. Only a complete walk is summarised, so the file counts are final
// and a resumed scan produces the same findings.
//
// The job holds a pending slot in the share's progress until the collector has
// written the summaries, so the share is never recorded as completed while its
// summaries can still be lost to an interruption.
func emitSensitiveFolderSummaries(ctx context.Context, jobs chan<- scanner.Job, tracker *scanner.SensitiveFolderTracker, base scanner.FileMetadata, stateManager *state.Manager, logger *logx.Logger) error {
	if dropped := tracker.Dropped(); dropped > 0 && logger != nil {
		logger.Warnf("sensitive folder summaries for %s/%s are limited; %d further folder matches were not tracked", base.Host, base.Share, dropped)
	}
	findings := tracker.Findings(base)
	if len(findings) == 0 {
		return nil
	}
	meta := base
	meta.FilePath = findings[0].FilePath
	if logger != nil {
		logger.Infof("sensitive folders on %s/%s: %d", base.Host, base.Share, len(findings))
	}
	job := scanner.Job{Metadata: meta, Findings: findings}
	if stateManager != nil {
		stateManager.AddPendingFiles(base.Host, base.Share, 1)
		job.OnComplete = func(_ scanner.FileMetadata, _ scanner.Evaluation, err error) {
			stateManager.RecordFileResultInMemory(base.Host, base.Share, "", 0, time.Time{}, err == nil)
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case jobs <- job:
		return nil
	}
}

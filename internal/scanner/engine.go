package scanner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"snablr/internal/archiveinspect"
	"snablr/internal/artifact"
	"snablr/internal/artifactbundle"
	"snablr/internal/awsinspect"
	"snablr/internal/backupinspect"
	"snablr/internal/browsercredinspect"
	"snablr/internal/cloudinspect"
	"snablr/internal/credentialanalysis"
	"snablr/internal/dbinspect"
	"snablr/internal/keyinspect"
	"snablr/internal/legacyoffice"
	"snablr/internal/metrics"
	"snablr/internal/pdftext"
	"snablr/internal/rules"
	"snablr/internal/sccminspect"
	"snablr/internal/sqliteinspect"
	"snablr/internal/textdecode"
	"snablr/internal/wiminspect"
	"snablr/internal/wincredinspect"
	"snablr/internal/windowsinspect"
	"snablr/pkg/logx"
)

type Options struct {
	Workers           int
	MaxFileSizeBytes  int64
	MaxReadBytes      int64
	SnippetBytes      int
	Archives          archiveinspect.Options
	WIM               wiminspect.Options
	SQLite            sqliteinspect.Options
	Recorder          metrics.Recorder
	ValidationMode    bool
	BundleCoordinator *artifactbundle.Coordinator
	SAMMaxBytes       int64
	SYSTEMMaxBytes    int64
	SECURITYMaxBytes  int64
	NTDSMaxBytes      int64
	// WithholdSensitiveContent reports the files ContentWithheld names by
	// name only, without opening them (stealth mode).
	WithholdSensitiveContent bool
}

type Engine struct {
	opts               Options
	manager            *rules.Manager
	sink               FindingSink
	log                *logx.Logger
	recorder           metrics.Recorder
	filenameScanner    FilenameScanner
	extensionScanner   ExtensionScanner
	contentScanner     ContentScanner
	filenameRules      []rules.Rule
	extensionRules     []rules.Rule
	contentRules       []rules.Rule
	pathRules          []rules.Rule
	contentExtHints    map[string]struct{}
	archiveExtHints    map[string]struct{}
	hasGenericText     bool
	backupInspector    backupinspect.Inspector
	awsInspector       awsinspect.Inspector
	cloudInspector     cloudinspect.Inspector
	browserInspector   browsercredinspect.Inspector
	dbInspector        dbinspect.Inspector
	keyInspector       keyinspect.Inspector
	sqliteInspector    sqliteinspect.Inspector
	wimInspector       wiminspect.Options
	winCredInspector   wincredinspect.Inspector
	windowsInspector   windowsinspect.Inspector
	sccmInspector      sccminspect.Inspector
	validationMode     bool
	validationSink     ValidationObserver
	credentialExporter SensitiveCredentialExporter
	candidateSink      CredentialCandidateSink
	jenkins            *jenkinsCorrelator
	bundleCoordinator  *artifactbundle.Coordinator
	samMaxBytes        int64
	systemMaxBytes     int64
	securityMaxBytes   int64
	ntdsMaxBytes       int64
}

func (e *Engine) SetCredentialExporter(exporter SensitiveCredentialExporter) {
	if e != nil {
		e.credentialExporter = exporter
	}
}

func (e *Engine) SetCredentialCandidateSink(sink CredentialCandidateSink) {
	if e != nil {
		e.candidateSink = sink
	}
}

// SetValidationObserver attaches the validation-mode observer once the output
// sink exists; RunScan builds the engine before its sink. Call it before
// scanning starts.
func (e *Engine) SetValidationObserver(observer ValidationObserver) {
	if e != nil {
		e.validationSink = observer
		e.contentScanner.observer = observer
	}
}

func NewEngine(opts Options, manager *rules.Manager, sink FindingSink, log *logx.Logger) *Engine {
	opts.Workers = ResolveWorkerCount(opts.Workers)
	if opts.SnippetBytes <= 0 {
		opts.SnippetBytes = 120
	}
	opts.Archives = resolveArchiveOptions(opts.Archives)
	if manager == nil {
		manager = &rules.Manager{}
	}
	filenameRules := manager.RulesByType(rules.RuleTypeFilename)
	extensionRules := manager.RulesByType(rules.RuleTypeExtension)
	contentRules := manager.RulesByType(rules.RuleTypeContent)
	contentExtHints, hasGenericText := buildContentRuleHints(contentRules)
	archiveExtHints := buildArchiveExtensionHints(contentExtHints)

	return &Engine{
		opts:              opts,
		manager:           manager,
		sink:              sink,
		log:               log,
		recorder:          opts.Recorder,
		filenameScanner:   FilenameScanner{},
		extensionScanner:  ExtensionScanner{},
		contentScanner:    NewContentScanner(opts.SnippetBytes, opts.ValidationMode, validationObserverForSink(sink), log),
		filenameRules:     filenameRules,
		extensionRules:    extensionRules,
		contentRules:      contentRules,
		pathRules:         manager.RulesByType(rules.RuleTypePath),
		contentExtHints:   contentExtHints,
		archiveExtHints:   archiveExtHints,
		hasGenericText:    hasGenericText,
		backupInspector:   backupinspect.New(),
		awsInspector:      awsinspect.New(),
		cloudInspector:    cloudinspect.New(),
		browserInspector:  browsercredinspect.New(),
		dbInspector:       dbinspect.New(),
		keyInspector:      keyinspect.New(),
		jenkins:           newJenkinsCorrelator(),
		sqliteInspector:   sqliteinspect.New(opts.SQLite),
		wimInspector:      opts.WIM,
		winCredInspector:  wincredinspect.New(),
		windowsInspector:  windowsinspect.New(),
		sccmInspector:     sccminspect.New(),
		validationMode:    opts.ValidationMode,
		validationSink:    validationObserverForSink(sink),
		bundleCoordinator: opts.BundleCoordinator,
		samMaxBytes:       opts.SAMMaxBytes,
		systemMaxBytes:    opts.SYSTEMMaxBytes,
		securityMaxBytes:  opts.SECURITYMaxBytes,
		ntdsMaxBytes:      opts.NTDSMaxBytes,
	}
}

func (e *Engine) Evaluate(meta FileMetadata, content []byte) Evaluation {
	return e.EvaluateContext(context.Background(), meta, content)
}

func (e *Engine) EvaluateContext(ctx context.Context, meta FileMetadata, content []byte) Evaluation {
	meta = meta.Normalized()
	if meta.IsDir {
		return Evaluation{
			Skipped:    true,
			SkipReason: "directories are not scanned as files",
		}
	}
	if e.withholdsContent(meta) {
		return e.metadataOnlyEvaluation(meta, "content withheld in stealth mode")
	}

	if e.shouldSkipByPath(meta) {
		// A skip rule suppresses rule matching, but credentials confirmed by the
		// harvester are still reported: recovered credentials must never exist
		// only in persisted evidence without a finding.
		_, credentialFindings, _ := e.harvestCredentialCandidatesWithOptions(meta, content, false)
		// Skip rules exist to cut noise, never to hide directly exploitable
		// artifacts: a Kerberos cache in /tmp or an LSASS dump in a Temp folder
		// is still reported by name.
		skippedFindings := append(credentialFindings, e.directExploitArtifactFindings(meta)...)
		// The worker already supplied the content NeedsContent asked for and the
		// harvester processed it, so the file is complete, not partial; marking
		// it partial made every resume re-read it.
		evaluation := Evaluation{
			Skipped:    true,
			SkipReason: "matched skip rule",
		}
		if len(skippedFindings) > 0 {
			evaluation.Findings = correlateFindings(meta, skippedFindings)
			e.recordValidationFindings(evaluation.Findings)
		}
		return evaluation
	}

	if shouldInspect, skipReason, isArchive := e.archiveDecision(meta); isArchive {
		if !shouldInspect {
			return e.metadataOnlyEvaluation(meta, skipReason)
		}
		return e.evaluateArchive(meta, content)
	}
	if shouldInspect, skipReason, isWIM := e.wimDecision(meta); isWIM {
		if !shouldInspect {
			return e.uninspectedWIMEvaluation(meta, skipReason)
		}
		return e.evaluateWIM(ctx, meta, content)
	}
	if shouldInspect, skipReason, isSQLite := e.sqliteDecision(meta); isSQLite && !shouldInspect {
		return e.metadataOnlyEvaluation(meta, skipReason)
	}

	// Loose SAM/SYSTEM/SECURITY/NTDS artifacts have their own size limits and
	// are routinely larger than the general limit (a SYSTEM hive is often over
	// 10 MiB), so they are routed before the general size gate.
	if kind, ok := e.looseBundleKind(meta); ok {
		return e.evaluateLooseBinary(ctx, meta, content, kind)
	}
	if e.opts.MaxFileSizeBytes > 0 && meta.Size > e.opts.MaxFileSizeBytes {
		if e.PrefixReadLimit(meta) > 0 && len(content) > 0 {
			return e.evaluatePrefix(meta, content)
		}
		return e.metadataOnlyEvaluation(meta, fmt.Sprintf("file exceeds max size limit of %d bytes", e.opts.MaxFileSizeBytes))
	}

	return e.evaluateStandard(meta, content, false)
}

// directExploitArtifactFindings returns the filename and extension findings
// for directly exploitable artifacts (private keys, SAM/SYSTEM/NTDS, Kerberos
// tickets, memory dumps, VM disks). Used for files under skip-rule paths.
func (e *Engine) directExploitArtifactFindings(meta FileMetadata) []Finding {
	candidates := append(e.filenameScanner.Scan(e.filenameRules, meta), e.extensionScanner.Scan(e.extensionRules, meta)...)
	findings := make([]Finding, 0, len(candidates))
	for _, finding := range candidates {
		if isDirectExploitArtifact(finding) {
			findings = append(findings, finding)
		}
	}
	return findings
}

// metadataOnlyEvaluation reports filename, extension, path and metadata
// inspector findings for a file whose content is deliberately not inspected
// (size limits or container limits). Name-based evidence such as a 4 GiB
// .vhdx or an oversized lsass.dmp is never dropped just because the file is
// too large to read. Content is not wanted, so the file is not left partial.
func (e *Engine) metadataOnlyEvaluation(meta FileMetadata, reason string) Evaluation {
	evaluation := e.evaluateStandard(meta, nil, false)
	evaluation.Skipped = true
	evaluation.SkipReason = reason
	evaluation.NeedContent = false
	return evaluation
}

// prefixReadExtensions are text formats whose leading content is meaningful
// on its own, so an oversized file is inspected by its first bytes instead of
// being skipped: SQL dumps, logs, transcripts, scripts and exported configs.
var prefixReadExtensions = map[string]struct{}{
	".txt": {}, ".log": {}, ".sql": {}, ".csv": {}, ".tsv": {}, ".json": {}, ".xml": {},
	".config": {}, ".ini": {}, ".conf": {}, ".cfg": {}, ".yml": {}, ".yaml": {}, ".toml": {},
	".properties": {}, ".env": {}, ".md": {}, ".ps1": {}, ".psm1": {}, ".bat": {}, ".cmd": {},
	".sh": {}, ".vbs": {}, ".py": {}, ".html": {}, ".htm": {},
}

// PrefixReadLimit reports how many leading bytes of an oversized text file
// should be read and inspected. Zero means the file is either read whole or
// not read at all.
func (e *Engine) PrefixReadLimit(meta FileMetadata) int64 {
	if e == nil {
		return 0
	}
	meta = meta.Normalized()
	if meta.IsDir || e.opts.MaxFileSizeBytes <= 0 || meta.Size <= e.opts.MaxFileSizeBytes {
		return 0
	}
	if _, ok := prefixReadExtensions[normalizeExtension(meta.Extension)]; !ok {
		return 0
	}
	if e.shouldSkipByPath(meta) {
		return 0
	}
	return e.opts.MaxFileSizeBytes
}

// evaluatePrefix inspects the leading bytes of an oversized text file. The
// findings are tagged so reviewers know the rest of the file was not read.
func (e *Engine) evaluatePrefix(meta FileMetadata, content []byte) Evaluation {
	if limit := e.PrefixReadLimit(meta); limit > 0 && int64(len(content)) > limit {
		content = content[:limit]
	}
	evaluation := e.evaluateStandard(meta, content, true)
	for i := range evaluation.Findings {
		evaluation.Findings[i].Tags = append(evaluation.Findings[i].Tags, PrefixOnlyTag)
	}
	return evaluation
}

// PrefixOnlyTag marks findings produced from only the leading bytes of a file
// that exceeded the size limit.
const PrefixOnlyTag = "content:prefix-only"

func (e *Engine) recordValidationFindings(findings []Finding) {
	if !e.validationMode || e.validationSink == nil || len(findings) == 0 {
		return
	}
	for _, finding := range findings {
		e.validationSink.RecordVisibleFinding(finding)
		if finding.ConfidenceBreakdown.TriageAdjustment < 0 || finding.TriageClass == "config-only" || finding.TriageClass == "weak-review" {
			e.validationSink.RecordDowngradedFinding(finding)
			if e.log != nil {
				e.log.Infof("validation: downgraded finding for %s rule=%s triage=%s confidence=%s", finding.FilePath, finding.RuleID, finding.TriageClass, finding.Confidence)
			}
		}
	}
}

func (e *Engine) ValidationMode() bool {
	return e != nil && e.validationMode
}

func validationObserverForSink(sink FindingSink) ValidationObserver {
	if sink == nil {
		return nil
	}
	observer, _ := sink.(ValidationObserver)
	return observer
}

func (e *Engine) NeedsContent(meta FileMetadata) bool {
	meta = meta.Normalized()
	if meta.IsDir || e.withholdsContent(meta) {
		return false
	}
	if e.shouldSkipByPath(meta) {
		return credentialanalysis.NeedsContent(meta.FilePath, meta.Name, meta.Size)
	}
	if shouldInspect, _, isArchive := e.archiveDecision(meta); isArchive {
		return shouldInspect
	}
	if shouldInspect, _, isWIM := e.wimDecision(meta); isWIM {
		return shouldInspect
	}
	if shouldInspect, _, isSQLite := e.sqliteDecision(meta); isSQLite {
		return shouldInspect
	}
	if _, ok := e.looseBundleKind(meta); ok {
		return true
	}
	if e.opts.MaxFileSizeBytes > 0 && meta.Size > e.opts.MaxFileSizeBytes {
		return e.PrefixReadLimit(meta) > 0
	}
	return e.shouldReadContent(meta, e.contentRules) ||
		credentialanalysis.NeedsContent(meta.FilePath, meta.Name, meta.Size) ||
		e.awsInspector.NeedsContent(awsCandidate(meta)) ||
		e.cloudInspector.NeedsContent(cloudCandidate(meta)) ||
		e.dbInspector.NeedsContent(dbCandidate(meta)) ||
		e.keyInspector.NeedsContent(keyCandidate(meta)) ||
		e.sqliteInspector.NeedsContent(sqliteCandidate(meta)) ||
		e.winCredInspector.NeedsContent(winCredCandidate(meta)) ||
		e.windowsInspector.NeedsContent(windowsCandidate(meta)) ||
		e.sccmInspector.NeedsContent(sccmCandidate(meta))
}

func (e *Engine) evaluateStandard(meta FileMetadata, content []byte, forceContent bool) Evaluation {
	return e.evaluateStandardWith(meta, content, forceContent, nil)
}

// evaluateStandardWith is evaluateStandard with extra findings the caller
// already made for the file, so they are correlated with the rest.
func (e *Engine) evaluateStandardWith(meta FileMetadata, content []byte, forceContent bool, extra []Finding) Evaluation {
	evaluation := Evaluation{}

	evaluation.Findings = append(evaluation.Findings, e.filenameScanner.Scan(e.filenameRules, meta)...)
	evaluation.Findings = append(evaluation.Findings, e.extensionScanner.Scan(e.extensionRules, meta)...)
	evaluation.Findings = append(evaluation.Findings, extra...)
	evaluation.Findings = append(evaluation.Findings, findingsFromBackupMatches(meta, e.backupInspector.InspectMetadata(backupCandidate(meta)))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromAWSMatches(meta, e.awsInspector.InspectMetadata(awsCandidate(meta)))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromBrowserCredMatches(meta, e.browserInspector.InspectMetadata(browserCredCandidate(meta)))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromDBMatches(meta, e.dbInspector.InspectMetadata(dbCandidate(meta)))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromWinCredMatches(meta, e.winCredInspector.InspectMetadata(winCredCandidate(meta)))...)

	evaluation.NeedContent = forceContent ||
		e.shouldReadContent(meta, e.contentRules) ||
		credentialanalysis.NeedsContent(meta.FilePath, meta.Name, meta.Size) ||
		e.awsInspector.NeedsContent(awsCandidate(meta)) ||
		e.cloudInspector.NeedsContent(cloudCandidate(meta)) ||
		e.dbInspector.NeedsContent(dbCandidate(meta)) ||
		e.keyInspector.NeedsContent(keyCandidate(meta)) ||
		e.sqliteInspector.NeedsContent(sqliteCandidate(meta)) ||
		e.winCredInspector.NeedsContent(winCredCandidate(meta)) ||
		e.windowsInspector.NeedsContent(windowsCandidate(meta)) ||
		e.sccmInspector.NeedsContent(sccmCandidate(meta))
	if !evaluation.NeedContent || len(content) == 0 {
		evaluation.Findings = correlateFindings(meta, e.resolveSensitiveFindings(meta, evaluation.Findings))
		evaluation.Findings = adjustAWSArtifactVisibility(evaluation.Findings)
		evaluation.Findings = adjustBrowserArtifactVisibility(evaluation.Findings)
		e.recordValidationFindings(evaluation.Findings)
		return evaluation
	}

	evaluation.ContentRead = true
	if e.opts.MaxReadBytes > 0 && int64(len(content)) > e.opts.MaxReadBytes {
		content = content[:e.opts.MaxReadBytes]
	}
	// A PDF is inspected through its text: content rules, the harvester and
	// the identity number check all read the extracted text. Encrypted and
	// scanned (image-only) documents have none and keep their raw bytes.
	if normalizeExtension(meta.Extension) == ".pdf" && pdftext.IsPDF(content) {
		if text, err := pdftext.Extract(content); err == nil {
			content = []byte(text)
		}
	}
	keyMatchesBeforeHarvest := e.keyInspector.InspectContent(keyCandidate(meta), content)
	harvestFailures, credentialFindings, harvested := e.harvestCredentialCandidatesWithOptions(meta, content, len(keyMatchesBeforeHarvest) > 0)
	evaluation.InspectionFailures = append(evaluation.InspectionFailures, harvestFailures...)
	evaluation.Findings = append(evaluation.Findings, credentialFindings...)
	evaluation.Findings = append(evaluation.Findings, e.recordJenkinsSecrets(meta, content)...)

	// Content rules operate on human-readable text. Legacy OLE/CFB Office files
	// are binary containers, so the recovered text is what the rules must see.
	// The extraction is bounded and only performed when the active rule set
	// actually targets this extension.
	ruleContent := content
	if legacyoffice.IsOLE(content) {
		if _, wanted := e.contentExtHints[normalizeExtension(meta.Extension)]; wanted {
			if document, ok := legacyoffice.Extract(content); ok {
				text := document.Text
				if strings.TrimSpace(text) == "" && len(document.Grid) > 0 {
					// Spreadsheets are rendered through the shared table renderer
					// so content rules see the same record form as modern formats.
					text = credentialanalysis.RenderTableText(document.Grid, "legacy spreadsheet")
				}
				if strings.TrimSpace(text) != "" {
					ruleContent = []byte(text)
				}
			}
		}
	}
	// Terminal colour and cursor sequences (coloured logs, transcripts, ANSI
	// art) are removed from the text the content rules match, so an embedded
	// "\x1b[1m" cannot hide an assignment. Stored evidence is unaffected.
	if stripped := textdecode.StripTerminalSequences(string(ruleContent)); len(stripped) != len(ruleContent) {
		ruleContent = []byte(stripped)
	}
	// Python documentation strings (docstrings, module EXAMPLES) hold usage
	// examples; content rules and connection-string inspection see the code
	// only. The harvester keeps the documentation as review material.
	inspectContent := content
	if credentialanalysis.IsPythonSource(meta.FilePath) {
		if masked, docs := credentialanalysis.MaskPythonDocumentation(string(ruleContent)); len(docs) > 0 {
			ruleContent = []byte(masked)
		}
		if masked, docs := credentialanalysis.MaskPythonDocumentation(string(content)); len(docs) > 0 {
			inspectContent = []byte(masked)
		}
	}
	// Natural-language credential expressions are normalised into the shared
	// assignment form so the existing content findings apply to them too, for
	// every text-bearing source.
	if text := strings.TrimSpace(string(ruleContent)); text != "" {
		if normalized := credentialanalysis.NormalizeCredentialExpressions(text); normalized != text {
			ruleContent = []byte(normalized)
		}
	}
	evaluation.Findings = append(evaluation.Findings, e.contentScanner.Scan(e.contentRules, meta, ruleContent)...)
	evaluation.Findings = append(evaluation.Findings, nationalIDFindings(meta, ruleContent)...)
	evaluation.Findings = append(evaluation.Findings, findingsFromAWSMatches(meta, e.awsInspector.InspectContent(awsCandidate(meta), inspectContent))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromCloudMatches(meta, e.cloudInspector.InspectContent(cloudCandidate(meta), inspectContent))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromWindowsMatches(meta, e.windowsInspector.InspectContent(windowsCandidate(meta), content))...)
	evaluation.Findings = append(evaluation.Findings, findingsFromSCCMMatches(meta, e.sccmInspector.InspectContent(sccmCandidate(meta), content))...)
	dbMatches := e.dbInspector.InspectContent(dbCandidate(meta), inspectContent)
	evaluation.Findings = append(evaluation.Findings, findingsFromDBMatches(meta, dbMatches)...)
	e.recordDBConnectionCandidates(meta, dbMatches)
	keyMatches := keyMatchesBeforeHarvest
	evaluation.Findings = append(evaluation.Findings, findingsFromKeyMatches(meta, keyMatches)...)
	e.recordKeyMaterialCandidates(meta, content, keyMatches)
	sqliteMatches := e.sqliteInspector.InspectContent(sqliteCandidate(meta), content)
	evaluation.Findings = append(evaluation.Findings, findingsFromSQLiteMatches(meta, sqliteMatches)...)
	e.recordSQLiteCredentialCandidates(meta, sqliteMatches)
	evaluation.Findings = correlateFindings(meta, e.resolveSensitiveFindings(meta, evaluation.Findings))
	evaluation.Findings = adjustAWSArtifactVisibility(evaluation.Findings)
	evaluation.Findings = adjustBrowserArtifactVisibility(evaluation.Findings)
	if len(evaluation.Findings) == 0 {
		// Credential material the harvester could not confirm is raised as a
		// review finding only when nothing else surfaces the file, so it never
		// merges into, or changes the triage of, another finding.
		if finding, ok := reviewCredentialFinding(meta, harvested); ok {
			evaluation.Findings = correlateFindings(meta, []Finding{finding})
		}
	}
	e.recordValidationFindings(evaluation.Findings)
	return evaluation
}

func (e *Engine) harvestCredentialCandidates(meta FileMetadata, content []byte) []InspectionFailure {
	failures, _, _ := e.harvestCredentialCandidatesWithOptions(meta, content, false)
	return failures
}

// harvestCredentialCandidatesWithNotes runs the shared harvester and returns any
// content-inspection limitations it reported, so the engine can distinguish a
// file that could not be read from one that was read but not fully parsed.
func (e *Engine) harvestCredentialCandidatesWithNotes(meta FileMetadata, content []byte) []InspectionFailure {
	failures, _, _ := e.harvestCredentialCandidatesWithOptions(meta, content, false)
	return failures
}

// harvestCredentialCandidatesWithOptions records harvested candidates and
// returns the harvester's inspection failures together with a finding for any
// confirmed credential material, and the harvested candidates.
func (e *Engine) harvestCredentialCandidatesWithOptions(meta FileMetadata, content []byte, skipPrivateKeys bool) ([]InspectionFailure, []Finding, []credentialanalysis.Candidate) {
	if e == nil || len(content) == 0 {
		return nil, nil, nil
	}
	candidates, notes := credentialanalysis.HarvestWithReport(credentialanalysis.HarvestInput{
		Content: content, Source: meta.Source, Host: meta.Host, Share: meta.Share,
		Path: meta.FilePath, Container: meta.ArchivePath,
		SkipPrivateKeys: skipPrivateKeys,
	})
	if e.candidateSink != nil {
		for _, candidate := range candidates {
			if err := e.candidateSink.RecordCredentialCandidate(candidate); err != nil && e.log != nil {
				e.log.Errorf("credential candidate recording failed for %s: %v", meta.FilePath, err)
			}
		}
	}
	findings := findingsFromConfirmedCredentials(meta, candidates)
	if len(notes) == 0 {
		return nil, findings, candidates
	}
	failures := make([]InspectionFailure, 0, len(notes))
	for _, note := range notes {
		failures = append(failures, InspectionFailure{
			Path: meta.FilePath, Parser: note.Parser, Category: note.Category, Detail: note.Detail,
		})
	}
	return failures, findings, candidates
}

// bundleKindLimit returns the size limit for a loose SAM, SYSTEM, SECURITY or
// NTDS artifact. These hives and databases are routinely larger than the
// general file size limit and have their own configured bounds.
func (e *Engine) bundleKindLimit(kind artifact.Kind) int64 {
	limit := e.samMaxBytes
	switch kind {
	case artifact.KindSYSTEM:
		limit = e.systemMaxBytes
	case artifact.KindSECURITY:
		limit = e.securityMaxBytes
	case artifact.KindNTDS:
		limit = e.ntdsMaxBytes
	}
	if limit <= 0 {
		limit = 512 * 1024 * 1024
	}
	return limit
}

// looseBundleKind reports whether a file is a loose SAM, SYSTEM, SECURITY or
// NTDS artifact within its own size limit that the bundle path should read.
func (e *Engine) looseBundleKind(meta FileMetadata) (artifact.Kind, bool) {
	if e.bundleCoordinator == nil {
		return "", false
	}
	kind, ok := artifact.KindForPath(meta.FilePath)
	if !ok || !isBundleArtifactKind(kind) || meta.Size > e.bundleKindLimit(kind) {
		return "", false
	}
	return kind, true
}

func (e *Engine) evaluateLooseBinary(ctx context.Context, meta FileMetadata, content []byte, kind artifact.Kind) Evaluation {
	evaluation := Evaluation{}
	if !meta.BundleDependency {
		evaluation = e.evaluateStandard(meta, nil, false)
	}
	if len(content) == 0 {
		return evaluation
	}
	limit := e.bundleKindLimit(kind)
	binary, err := artifact.NewTempFile(os.TempDir(), kind, artifact.Origin{
		Host: meta.Host, Share: meta.Share, ContainerPath: meta.FilePath, ContainerType: "loose",
	})
	if err != nil {
		return evaluation
	}
	if _, err := binary.WriteFrom(ctx, bytes.NewReader(content), limit); err != nil {
		_ = binary.Close()
		return evaluation
	}
	addResult, addErr := e.bundleCoordinator.Add(ctx, binary)
	if addErr != nil || !bundleAccepted(addResult.State) {
		evaluation.BinaryArtifacts = append(evaluation.BinaryArtifacts, binary)
		return evaluation
	}
	if addResult.Result != nil && addResult.Result.Status == artifactbundle.BundleParsed {
		finding := findingFromSAMBundle(meta, addResult.Result)
		evaluation.Findings = append(evaluation.Findings, finding)
		e.recordValidationFindings([]Finding{finding})
		e.exportSAMBundle(addResult.Result)
	}
	if addResult.SecurityResult != nil && addResult.SecurityResult.Status == artifactbundle.BundleParsed && (addResult.SecurityResult.SecretsDecoded > 0 || addResult.SecurityResult.CachedDomainDecoded > 0) {
		finding := findingFromSecurityBundle(meta, addResult.SecurityResult)
		evaluation.Findings = append(evaluation.Findings, finding)
		e.recordValidationFindings([]Finding{finding})
	}
	if addResult.NTDSResult != nil && addResult.NTDSResult.Status == artifactbundle.BundleParsed && addResult.NTDSResult.AccountsWithCurrentNTHash > 0 {
		finding := findingFromNTDSBundle(meta, addResult.NTDSResult)
		evaluation.Findings = append(evaluation.Findings, finding)
		e.recordValidationFindings([]Finding{finding})
		e.exportNTDSBundle(addResult.NTDSResult)
	}
	return evaluation
}

func isBundleArtifactKind(kind artifact.Kind) bool {
	return kind == artifact.KindSAM || kind == artifact.KindSYSTEM || kind == artifact.KindSECURITY || kind == artifact.KindNTDS
}

func bundleAccepted(state artifactbundle.AddState) bool {
	switch state {
	case artifactbundle.ArtifactWaiting, artifactbundle.ArtifactParsed,
		artifactbundle.ArtifactMalformed, artifactbundle.ArtifactUnsupported,
		artifactbundle.ArtifactFailed:
		return true
	default:
		return false
	}
}

func (e *Engine) submitBinaryArtifact(ctx context.Context, binary artifact.Binary) (artifactbundle.AddResult, error) {
	if e.bundleCoordinator == nil {
		return artifactbundle.AddResult{}, artifactbundle.ErrClosed
	}
	return e.bundleCoordinator.Add(ctx, binary)
}

func (e *Engine) evaluateArchive(meta FileMetadata, content []byte) Evaluation {
	evaluation := Evaluation{NeedContent: true}
	// The container's own filename, path, and extension are discovery signals
	// and must not depend on the archive body being readable. Office documents
	// and archives previously had only their members evaluated, so a name such
	// as "passordliste.docx" could never match a filename rule.
	evaluation.Findings = append(evaluation.Findings, e.evaluateStandard(meta, nil, false).Findings...)
	if len(content) == 0 {
		evaluation.Skipped = true
		evaluation.SkipReason = "archive content unavailable"
		return evaluation
	}
	evaluation.ContentRead = true

	archiveExt := archiveinspect.ResolveArchiveExtension(meta.Name, meta.FilePath, meta.Extension)
	var (
		result archiveinspect.Result
		err    error
	)
	switch archiveExt {
	case ".zip", ".docx", ".xlsx", ".xlsm", ".pptx":
		result, err = archiveinspect.InspectZIP(content, archiveExt, e.opts.Archives, e.archiveExtHints)
	case ".tar", ".tar.gz", ".tgz":
		result, err = archiveinspect.InspectTAR(content, archiveExt, e.opts.Archives, e.archiveExtHints)
	default:
		evaluation.Skipped = true
		evaluation.SkipReason = fmt.Sprintf("unsupported archive type %q", archiveExt)
		return evaluation
	}
	if err != nil {
		evaluation.Skipped = true
		evaluation.SkipReason = fmt.Sprintf("archive inspection failed: %v", err)
		return evaluation
	}
	if !result.Inspected {
		evaluation.Skipped = true
		evaluation.SkipReason = result.SkipReason
		return evaluation
	}

	findings := evaluation.Findings
	for _, member := range result.Members {
		memberMeta := meta
		memberMeta.ArchivePath = meta.FilePath
		memberMeta.ArchiveMemberPath = member.Path
		memberMeta.ArchiveLocalInspect = result.InspectedLocally
		memberMeta.FilePath = archiveDisplayPath(meta.FilePath, member.Path)
		memberMeta.Name = member.Name
		memberMeta.Extension = member.Extension
		memberMeta.Size = member.Size

		memberEvaluation := e.evaluateStandard(memberMeta, member.Content, true)
		findings = append(findings, memberEvaluation.Findings...)
		evaluation.InspectionFailures = append(evaluation.InspectionFailures, memberEvaluation.InspectionFailures...)
	}

	evaluation.Findings = findings
	return evaluation
}

func (e *Engine) evaluateWIM(ctx context.Context, meta FileMetadata, content []byte) Evaluation {
	evaluation := Evaluation{NeedContent: true}
	if len(content) == 0 {
		evaluation.Skipped = true
		evaluation.SkipReason = "wim content unavailable"
		return evaluation
	}
	evaluation.ContentRead = true

	wimOptions := e.wimInspector
	// Targeted Office content inspection reuses the configured filename
	// discovery rules, so vocabulary lives in one place and the configured
	// member/byte limits still bound extraction.
	wimOptions.OfficeInterest = e.officeMemberInterest()
	result, err := wiminspect.Inspect(ctx, content, wimOptions, artifact.Origin{
		Host: meta.Host, Share: meta.Share, ContainerPath: meta.FilePath,
	})
	if err != nil {
		evaluation.Skipped = true
		evaluation.SkipReason = fmt.Sprintf("wim inspection failed: %v", err)
		evaluation.Findings = e.failedWIMFindings(meta, evaluation.SkipReason)
		return evaluation
	}
	if !result.Inspected {
		evaluation.Skipped = true
		evaluation.SkipReason = result.SkipReason
		evaluation.Findings = e.failedWIMFindings(meta, evaluation.SkipReason)
		return evaluation
	}
	return e.wimResultEvaluation(ctx, meta, result, evaluation)
}

// wimResultEvaluation turns the members extracted from a WIM into findings.
func (e *Engine) wimResultEvaluation(ctx context.Context, meta FileMetadata, result wiminspect.Result, evaluation Evaluation) Evaluation {
	evaluation.Cleanup = result.Cleanup
	evaluation.BinaryArtifacts = make([]artifact.Binary, 0, len(result.BinaryMembers))
	findings := make([]Finding, 0)
	for _, binary := range result.BinaryMembers {
		if isBundleArtifactKind(binary.Artifact.Kind()) {
			addResult, addErr := e.submitBinaryArtifact(ctx, binary.Artifact)
			if addErr == nil && bundleAccepted(addResult.State) {
				if addResult.Result != nil && addResult.Result.Status == artifactbundle.BundleParsed {
					finding := findingFromSAMBundle(meta, addResult.Result)
					findings = append(findings, finding)
					e.recordValidationFindings([]Finding{finding})
					e.exportSAMBundle(addResult.Result)
				}
				if addResult.SecurityResult != nil && addResult.SecurityResult.Status == artifactbundle.BundleParsed && (addResult.SecurityResult.SecretsDecoded > 0 || addResult.SecurityResult.CachedDomainDecoded > 0) {
					finding := findingFromSecurityBundle(meta, addResult.SecurityResult)
					findings = append(findings, finding)
					e.recordValidationFindings([]Finding{finding})
				}
				if addResult.NTDSResult != nil && addResult.NTDSResult.Status == artifactbundle.BundleParsed && addResult.NTDSResult.AccountsWithCurrentNTHash > 0 {
					finding := findingFromNTDSBundle(meta, addResult.NTDSResult)
					findings = append(findings, finding)
					e.recordValidationFindings([]Finding{finding})
					e.exportNTDSBundle(addResult.NTDSResult)
				}
				continue
			}
		}
		evaluation.BinaryArtifacts = append(evaluation.BinaryArtifacts, binary.Artifact)
	}
	for _, member := range result.BinaryMembers {
		memberMeta := meta
		memberMeta.ArchivePath = meta.FilePath
		memberMeta.ArchiveMemberPath = member.Path
		memberMeta.ArchiveLocalInspect = result.InspectedLocally
		memberMeta.FilePath = wimDisplayPath(meta.FilePath, member.ImageIndex, member.Path)
		memberMeta.Name = member.Name
		memberMeta.Extension = member.Extension
		memberMeta.Size = member.Size
		metadataEvaluation := e.evaluateStandard(memberMeta, nil, false)
		findings = append(findings, metadataEvaluation.Findings...)
	}
	for _, member := range result.Members {
		memberMeta := meta
		memberMeta.ArchivePath = meta.FilePath
		memberMeta.ArchiveMemberPath = member.Path
		memberMeta.ArchiveLocalInspect = result.InspectedLocally
		memberMeta.FilePath = wimDisplayPath(meta.FilePath, member.ImageIndex, member.Path)
		memberMeta.Name = member.Name
		memberMeta.Extension = member.Extension
		memberMeta.Size = member.Size

		if isOfficeDocumentExtension(member.Extension) && member.ContentRead && len(member.Content) > 0 {
			// An interesting Office document inside the image is parsed by the
			// shared OOXML pipeline so its reconstructed text reaches the same
			// credentialanalysis path as a loose document.
			memberEvaluation := e.evaluateArchive(memberMeta, member.Content)
			findings = append(findings, memberEvaluation.Findings...)
			evaluation.InspectionFailures = append(evaluation.InspectionFailures, memberEvaluation.InspectionFailures...)
			continue
		}
		if isLegacyOfficeDocumentExtension(member.Extension) && member.ContentRead && len(member.Content) > 0 {
			// Legacy OLE/CFB Office members are reconstructed inside the shared
			// harvester, so the ordinary path (which invokes it) is correct.
			memberEvaluation := e.evaluateStandard(memberMeta, member.Content, true)
			findings = append(findings, memberEvaluation.Findings...)
			evaluation.InspectionFailures = append(evaluation.InspectionFailures, memberEvaluation.InspectionFailures...)
			continue
		}
		memberEvaluation := e.evaluateStandard(memberMeta, member.Content, member.ContentRead)
		findings = append(findings, memberEvaluation.Findings...)
	}

	evaluation.Findings = findings
	return evaluation
}

func (e *Engine) archiveDecision(meta FileMetadata) (bool, string, bool) {
	normalized := archiveinspect.ResolveArchiveExtension(meta.Name, meta.FilePath, meta.Extension)
	switch normalized {
	case ".zip", ".docx", ".xlsx", ".xlsm", ".pptx", ".tar", ".tar.gz", ".tgz":
	default:
		return false, "", false
	}
	shouldInspect, reason := archiveinspect.ShouldInspect(archiveinspect.Candidate{
		Name:      meta.Name,
		Extension: meta.Extension,
		Size:      meta.Size,
	}, e.opts.Archives)
	return shouldInspect, reason, true
}

func (e *Engine) wimDecision(meta FileMetadata) (bool, string, bool) {
	if normalizeExtension(meta.Extension) != ".wim" {
		return false, "", false
	}
	shouldInspect, reason := wiminspect.ShouldInspect(wiminspect.Candidate{
		Share:     meta.Share,
		FilePath:  meta.FilePath,
		Name:      meta.Name,
		Extension: meta.Extension,
		Size:      meta.Size,
	}, e.wimInspector)
	return shouldInspect, reason, true
}

func (e *Engine) sqliteDecision(meta FileMetadata) (bool, string, bool) {
	switch normalizeExtension(meta.Extension) {
	case ".sqlite", ".sqlite3", ".db", ".db3":
		shouldInspect, reason := sqliteinspect.ShouldInspect(sqliteCandidate(meta), e.opts.SQLite)
		return shouldInspect, reason, true
	default:
		return false, "", false
	}
}

func (e *Engine) shouldReadContent(meta FileMetadata, contentRules []rules.Rule) bool {
	if e.opts.MaxReadBytes > 0 && meta.Size > e.opts.MaxReadBytes {
		return false
	}
	if len(contentRules) == 0 {
		return false
	}
	if !e.hasGenericText {
		if _, ok := e.contentExtHints[normalizeExtension(meta.Extension)]; !ok {
			return false
		}
	}
	return e.contentScanner.NeedsContent(contentRules, meta)
}

func (e *Engine) shouldSkipByPath(meta FileMetadata) bool {
	ext := meta.Extension
	if resolved := archiveinspect.ResolveArchiveExtension(meta.Name, meta.FilePath, meta.Extension); resolved != "" {
		switch resolved {
		case ".zip", ".docx", ".xlsx", ".xlsm", ".pptx", ".tar", ".tar.gz", ".tgz":
			ext = resolved
		}
	}
	candidate := rules.Candidate{
		Path:      meta.FilePath,
		Name:      meta.Name,
		Extension: ext,
		Size:      meta.Size,
		IsDir:     meta.IsDir,
	}
	skip, _ := e.manager.ShouldExclude(candidate)
	return skip
}

func (e *Engine) Run(ctx context.Context, targets []string) error {
	bufferSize := e.opts.Workers * 2
	if bufferSize <= 0 {
		bufferSize = 2
	}

	jobs := make(chan Job, bufferSize)
	errCh := make(chan error, 1)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		err := NewWorkerPool(e, e.sink, e.log, e.recorder, e.opts.Workers).Scan(runCtx, jobs)
		if err != nil {
			// The pool has stopped reading jobs: release the producer.
			cancel()
		}
		errCh <- err
	}()

	var enqueueErr error
	for _, target := range targets {
		if err := e.enqueueTarget(runCtx, jobs, target); err != nil {
			enqueueErr = err
			break
		}
	}

	close(jobs)
	workerErr := <-errCh

	if workerErr != nil {
		return workerErr
	}
	if enqueueErr != nil {
		return enqueueErr
	}
	if e.sink != nil {
		return e.sink.Close()
	}
	return nil
}

func (e *Engine) enqueueTarget(ctx context.Context, jobs chan<- Job, target string) error {
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("stat %s: %w", target, err)
	}
	if !info.IsDir() {
		meta := FileMetadata{
			FilePath:  target,
			Size:      info.Size(),
			IsDir:     false,
			Name:      info.Name(),
			Extension: filepath.Ext(info.Name()),
		}
		return submitJob(ctx, jobs, Job{
			Metadata: meta,
			LoadContent: func(_ context.Context, _ FileMetadata) ([]byte, error) {
				return readLimited(target, e.opts.MaxReadBytes)
			},
		})
	}

	return filepath.Walk(target, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			if e.log != nil {
				e.log.Warnf("walk error for %s: %v", path, walkErr)
			}
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if info.IsDir() {
			meta := FileMetadata{
				FilePath: path,
				Size:     info.Size(),
				IsDir:    true,
				Name:     info.Name(),
			}.Normalized()
			if e.shouldSkipByPath(meta) {
				return filepath.SkipDir
			}
			return nil
		}

		meta := FileMetadata{
			FilePath:  path,
			Size:      info.Size(),
			IsDir:     false,
			Name:      info.Name(),
			Extension: filepath.Ext(info.Name()),
		}
		return submitJob(ctx, jobs, Job{
			Metadata: meta,
			LoadContent: func(_ context.Context, _ FileMetadata) ([]byte, error) {
				return readLimited(path, e.opts.MaxReadBytes)
			},
		})
	})
}

func submitJob(ctx context.Context, jobs chan<- Job, job Job) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case jobs <- job:
		return nil
	}
}

func readLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

var regexCache sync.Map

func compiledPattern(rule rules.Rule) (*regexp.Regexp, error) {
	key := rule.ID + ":" + rule.Pattern
	if cached, ok := regexCache.Load(key); ok {
		return cached.(*regexp.Regexp), nil
	}

	expr := rule.Pattern
	if !rule.CaseSensitive {
		expr = "(?i)" + expr
	}

	compiled, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	regexCache.Store(key, compiled)
	return compiled, nil
}

func firstMatch(rule rules.Rule, input string) (string, bool) {
	rx, err := compiledPattern(rule)
	if err != nil {
		return "", false
	}

	match := rx.FindString(input)
	if match == "" {
		return "", false
	}
	return match, true
}

func ruleMatchesMetadata(rule rules.Rule, meta FileMetadata) bool {
	if rule.MaxFileSize > 0 && meta.Size > rule.MaxFileSize {
		return false
	}
	if len(rule.FileExtensions) > 0 && !extensionAllowed(meta.Extension, rule.FileExtensions) {
		return false
	}
	if len(rule.IncludePaths) > 0 && !containsPath(meta.FilePath, rule.IncludePaths) {
		return false
	}
	if len(rule.ExcludePaths) > 0 && containsPath(meta.FilePath, rule.ExcludePaths) {
		return false
	}
	return true
}

func extensionAllowed(ext string, allowed []string) bool {
	normalized := normalizeExtension(ext)
	for _, candidate := range allowed {
		if normalized == normalizeExtension(candidate) {
			return true
		}
	}
	return false
}

// containsPath applies rule include/exclude path patterns with the same
// whole-segment semantics as the rule manager (rules.PathMatchesAny).
func containsPath(path string, patterns []string) bool {
	return rules.PathMatchesAny(path, patterns)
}

func buildContentRuleHints(ruleSet []rules.Rule) (map[string]struct{}, bool) {
	hints := make(map[string]struct{})
	hasGeneric := false
	for _, rule := range ruleSet {
		if rule.Action == rules.ActionSkip {
			continue
		}
		if len(rule.FileExtensions) == 0 {
			hasGeneric = true
			continue
		}
		for _, ext := range rule.FileExtensions {
			normalized := normalizeExtension(ext)
			if normalized == "" {
				continue
			}
			hints[normalized] = struct{}{}
		}
	}
	return hints, hasGeneric
}

func buildArchiveExtensionHints(contentHints map[string]struct{}) map[string]struct{} {
	hints := map[string]struct{}{
		".txt":        {},
		".ini":        {},
		".conf":       {},
		".config":     {},
		".xml":        {},
		".json":       {},
		".yaml":       {},
		".yml":        {},
		".csv":        {},
		".tsv":        {},
		".html":       {},
		".htm":        {},
		".log":        {},
		".ps1":        {},
		".bat":        {},
		".cmd":        {},
		".vbs":        {},
		".sh":         {},
		".bash":       {},
		".zsh":        {},
		".py":         {},
		".rb":         {},
		".php":        {},
		".pl":         {},
		".js":         {},
		".ts":         {},
		".cs":         {},
		".vb":         {},
		".java":       {},
		".go":         {},
		".sql":        {},
		".reg":        {},
		".env":        {},
		".md":         {},
		".markdown":   {},
		".dsn":        {},
		".udl":        {},
		".ora":        {},
		".properties": {},
		".toml":       {},
		".ovpn":       {},
		".ppk":        {},
		".sqlite":     {},
		".sqlite3":    {},
		".db":         {},
		".db3":        {},
	}
	for ext := range contentHints {
		hints[normalizeExtension(ext)] = struct{}{}
	}
	return hints
}

func archiveDisplayPath(outerPath, memberPath string) string {
	return rules.NormalizePath(strings.TrimSpace(outerPath) + "!" + strings.TrimSpace(memberPath))
}

// wimDisplayPath records the image index in the logical member path so
// provenance survives multi-index images, for example
// "backup.wim[index=2]!Users/Admin/Desktop/passordliste.docx".
func wimDisplayPath(outerPath string, imageIndex int, memberPath string) string {
	outer := rules.NormalizePath(strings.TrimSpace(outerPath))
	if imageIndex > 0 {
		outer += "[index=" + strconv.Itoa(imageIndex) + "]"
	}
	return outer + "!" + rules.NormalizePath(strings.TrimSpace(memberPath))
}

func isOfficeDocumentExtension(extension string) bool {
	switch strings.ToLower(strings.TrimSpace(extension)) {
	case ".docx", ".xlsx", ".xlsm", ".pptx":
		return true
	default:
		return false
	}
}

// isLegacyOfficeDocumentExtension covers the OLE/CFB Office families that the
// shared harvester reconstructs (Word 97-2003, Excel 97-2003, PowerPoint
// 97-2003).
func isLegacyOfficeDocumentExtension(extension string) bool {
	switch strings.ToLower(strings.TrimSpace(extension)) {
	case ".doc", ".xls", ".ppt":
		return true
	default:
		return false
	}
}

// officeMemberInterest reuses the configured filename discovery rules to decide
// whether an Office document found inside a container (WIM image member) is
// interesting enough for targeted content inspection. Returning nil disables
// Office content extraction.
func (e *Engine) officeMemberInterest() func(string) bool {
	if e == nil || len(e.filenameRules) == 0 {
		return nil
	}
	rules := e.filenameRules
	scanner := e.filenameScanner
	return func(memberPath string) bool {
		memberPath = strings.TrimSpace(memberPath)
		if memberPath == "" {
			return false
		}
		meta := FileMetadata{
			FilePath:  memberPath,
			Name:      path.Base(strings.ReplaceAll(memberPath, `\`, "/")),
			Extension: strings.ToLower(filepath.Ext(memberPath)),
		}
		return len(scanner.Scan(rules, meta)) > 0
	}
}

func normalizeExtension(ext string) string {
	if ext == "" {
		return ""
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	return strings.ToLower(ext)
}

func resolveArchiveOptions(opts archiveinspect.Options) archiveinspect.Options {
	if !opts.Enabled && !opts.AllowLargeZIPs && !opts.AllowLargeTARs && opts.AutoZIPMaxSize == 0 && opts.MaxZIPSize == 0 && opts.AutoTARMaxSize == 0 && opts.MaxTARSize == 0 && opts.MaxMembers == 0 && opts.MaxMemberBytes == 0 && opts.MaxTotalUncompressed == 0 && !opts.InspectExtensionlessText {
		return archiveinspect.Options{
			Enabled:                  true,
			AutoZIPMaxSize:           10 * 1024 * 1024,
			AllowLargeZIPs:           false,
			MaxZIPSize:               10 * 1024 * 1024,
			AutoTARMaxSize:           10 * 1024 * 1024,
			AllowLargeTARs:           false,
			MaxTARSize:               10 * 1024 * 1024,
			MaxMembers:               64,
			MaxMemberBytes:           512 * 1024,
			MaxTotalUncompressed:     4 * 1024 * 1024,
			InspectExtensionlessText: true,
		}
	}
	if opts.AutoZIPMaxSize <= 0 {
		opts.AutoZIPMaxSize = 10 * 1024 * 1024
	}
	if opts.MaxZIPSize <= 0 {
		opts.MaxZIPSize = opts.AutoZIPMaxSize
	}
	if opts.AutoTARMaxSize <= 0 {
		opts.AutoTARMaxSize = 10 * 1024 * 1024
	}
	if opts.MaxTARSize <= 0 {
		opts.MaxTARSize = opts.AutoTARMaxSize
	}
	if opts.MaxMembers <= 0 {
		opts.MaxMembers = 64
	}
	if opts.MaxMemberBytes <= 0 {
		opts.MaxMemberBytes = 512 * 1024
	}
	if opts.MaxTotalUncompressed <= 0 {
		opts.MaxTotalUncompressed = 4 * 1024 * 1024
	}
	return opts
}

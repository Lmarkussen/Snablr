package scanner

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"

	"snablr/internal/rules"
)

// Special-category personal data (child welfare, mental health, health, social
// services, special education, crisis shelters, substance abuse) is reported
// in three tiers, all driven by rule tags so the vocabulary stays in YAML:
//
//   - folder (path rules tagged sensitive:folder): a folder named after such a
//     service is reported once, as a summary of the files below it;
//   - document (filename rules tagged sensitive:document): a file named after a
//     case document (bekymringsmelding, epikrise, ...) is reported on its own;
//   - topic (sensitive:topic): a file that only mentions the subject is review
//     material;
//   - case markers (sensitive:case-marker): person or case fields such as
//     "Fødselsnummer:" only count inside a sensitive context, where they turn
//     the file into a case file.
//
// Findings tagged always-flag are always actionable.
const (
	tagAlwaysFlag          = "always-flag"
	tagSensitiveFolder     = "sensitive:folder"
	tagSensitiveDocument   = "sensitive:document"
	tagSensitiveTopic      = "sensitive:topic"
	tagSensitiveCaseMarker = "sensitive:case-marker"
	tagSensitiveCaseFile   = "sensitive:case-file"
	tagSensitiveSummary    = "sensitive:folder-summary"
	tagSensitiveTemplate   = "sensitive:template"
)

// sensitiveFolderSampleSize is how many file paths a folder summary lists.
const sensitiveFolderSampleSize = 20

// sensitiveFolderLimit bounds the folders one share walk tracks.
const sensitiveFolderLimit = 10000

func hasAlwaysFlagTag(f Finding) bool {
	return findingHasTag(f, tagAlwaysFlag)
}

func isSensitiveTopicOnly(f Finding) bool {
	return findingHasTag(f, tagSensitiveTopic) && !hasAlwaysFlagTag(f)
}

// folderMatch is the outermost folder on a path matched by one path rule.
type folderMatch struct {
	rule    rules.Rule
	root    string
	segment string
}

// matchFolders returns, per path rule, the outermost folder on filePath whose
// name matches the rule.
func matchFolders(pathRules []rules.Rule, filePath string) []folderMatch {
	if len(pathRules) == 0 {
		return nil
	}
	segments := rules.FolderSegments(filePath)
	if len(segments) == 0 {
		return nil
	}
	meta := FileMetadata{FilePath: filePath, Extension: strings.ToLower(path.Ext(filePath))}
	var matches []folderMatch
	for _, rule := range pathRules {
		if rule.Action == rules.ActionSkip || !ruleMatchesMetadata(rule, meta) {
			continue
		}
		rx, err := compiledPattern(rule)
		if err != nil {
			continue
		}
		for index, segment := range segments {
			if rx.MatchString(segment) {
				matches = append(matches, folderMatch{rule: rule, root: strings.Join(segments[:index+1], "/"), segment: segment})
				break
			}
		}
	}
	return matches
}

// inSensitiveFolder reports whether a file (or the container of an archive
// member) lies below a folder tagged sensitive:folder.
func (e *Engine) inSensitiveFolder(meta FileMetadata) bool {
	container := meta.FilePath
	if strings.TrimSpace(meta.ArchivePath) != "" {
		container = meta.ArchivePath
	}
	for _, match := range matchFolders(e.pathRules, container) {
		if ruleHasTag(match.rule, tagSensitiveFolder) {
			return true
		}
	}
	return false
}

// containerNamedSensitive reports whether the archive or Office document an
// archive member came from is itself named after a sensitive subject, so the
// member's case markers have context.
func (e *Engine) containerNamedSensitive(meta FileMetadata) bool {
	container := strings.TrimSpace(meta.ArchivePath)
	if container == "" {
		return false
	}
	if index := strings.LastIndex(container, "!"); index >= 0 {
		container = container[index+1:]
	}
	name := path.Base(strings.ReplaceAll(container, `\`, "/"))
	outer := FileMetadata{FilePath: meta.ArchivePath, Name: name, Extension: strings.ToLower(path.Ext(name))}
	for _, rule := range e.filenameRules {
		if !ruleHasTag(rule, tagSensitiveTopic) && !ruleHasTag(rule, tagSensitiveDocument) {
			continue
		}
		if !ruleMatchesMetadata(rule, outer) {
			continue
		}
		if _, ok := firstMatch(rule, name); ok {
			return true
		}
	}
	return false
}

// resolveSensitiveFindings applies the tier rules to one file's findings
// before they are correlated.
func (e *Engine) resolveSensitiveFindings(meta FileMetadata, findings []Finding) []Finding {
	if len(findings) == 0 {
		return findings
	}
	hasMarker := false
	hasSensitive := false
	for _, finding := range findings {
		if findingHasTag(finding, tagSensitiveCaseMarker) || findingHasTag(finding, tagNationalID) {
			hasMarker = true
		}
		if findingHasTag(finding, tagSensitiveTopic) || findingHasTag(finding, tagSensitiveDocument) {
			hasSensitive = true
		}
	}
	if !hasMarker && !hasSensitive {
		return findings
	}
	inFolder := e.inSensitiveFolder(meta)
	context := inFolder || hasSensitive || e.containerNamedSensitive(meta)
	template := isTemplateOrGuidance(meta)

	caseFile := false
	out := findings[:0:0]
	for _, finding := range findings {
		switch {
		case findingHasTag(finding, tagNationalID):
			// Identity numbers are reported on their own merits; in a sensitive
			// context they identify the people the case is about.
			if context && !template && !findingHasTag(finding, tagSyntheticID) {
				finding = asSensitiveCaseFile(finding, inFolder)
				finding.Category = "sensitive-personal-data"
				finding.Tags = removeTag(finding.Tags, tagTriageReview)
				caseFile = true
			}
		case findingHasTag(finding, tagSensitiveCaseMarker):
			// Person and case fields are everywhere (HR, school, invoices); they
			// only matter where the subject is sensitive.
			if !context {
				continue
			}
			if template {
				finding = asSensitiveTemplate(finding)
			} else {
				finding = asSensitiveCaseFile(finding, inFolder)
				caseFile = true
			}
		case findingHasTag(finding, tagSensitiveDocument) && (template || bareDocumentName(meta, finding)):
			finding = asSensitiveTemplate(finding)
		}
		out = append(out, finding)
	}
	if !inFolder || caseFile {
		return out
	}
	// Inside a reported sensitive folder the folder summary already covers
	// files that are not case files, so their subject matches are not repeated
	// one file at a time.
	kept := out[:0]
	for _, finding := range out {
		if findingHasTag(finding, tagSensitiveTopic) || findingHasTag(finding, tagSensitiveDocument) || findingHasTag(finding, tagSensitiveCaseMarker) {
			continue
		}
		kept = append(kept, finding)
	}
	return kept
}

func asSensitiveCaseFile(f Finding, inFolder bool) Finding {
	f.Severity = string(rules.SeverityCritical)
	f.Tags = appendUniqueTag(appendUniqueTag(f.Tags, tagAlwaysFlag), tagSensitiveCaseFile)
	reason := "person or case fields appear in a document about a sensitive subject"
	if inFolder {
		reason = "person or case fields appear in a document stored in a sensitive service folder"
	}
	f.ConfidenceReasons = appendUniqueReason(f.ConfidenceReasons, reason)
	return f
}

// asSensitiveTemplate keeps a blank form, template or guidance document as
// review material: it names a case document without being one.
func asSensitiveTemplate(f Finding) Finding {
	tags := f.Tags[:0:0]
	for _, tag := range f.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), tagAlwaysFlag) {
			continue
		}
		tags = append(tags, tag)
	}
	f.Tags = appendUniqueTag(appendUniqueTag(tags, tagSensitiveTopic), tagSensitiveTemplate)
	if severityRank(f.Severity) > severityRank("medium") {
		f.Severity = "medium"
	}
	f.ConfidenceReasons = appendUniqueReason(f.ConfidenceReasons, "the file looks like a template, routine or guidance document")
	return f
}

// bareDocumentName reports a file named only after its document type
// ("Epikrise.docx", "Individuell_opplæringsplan.pdf"): a blank form or
// reference copy, not one person's case document, which carries a name, date
// or number as well.
func bareDocumentName(meta FileMetadata, f Finding) bool {
	if f.SignalType != "filename" {
		return false
	}
	name := meta.Name
	if strings.TrimSpace(meta.ArchivePath) != "" {
		return false
	}
	stem := strings.TrimSuffix(name, path.Ext(name))
	match := strings.TrimSpace(f.Match)
	if match == "" {
		return false
	}
	if index := strings.Index(strings.ToLower(stem), strings.ToLower(match)); index >= 0 {
		stem = stem[:index] + " " + stem[index+len(match):]
	}
	for _, token := range strings.FieldsFunc(stem, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if _, filler := bareNameFiller[strings.ToLower(token)]; !filler {
			return false
		}
	}
	return true
}

// bareNameFiller are words that do not make a document name personal.
var bareNameFiller = map[string]struct{}{
	"om": {}, "til": {}, "for": {}, "fra": {}, "og": {}, "i": {}, "av": {}, "ny": {}, "nytt": {}, "kopi": {}, "copy": {},
}

// templateWords name blank forms, routines, guidance and published reports.
var templateWords = map[string]struct{}{
	"mal": {}, "maler": {}, "malen": {}, "template": {}, "templates": {}, "eksempel": {}, "eksempler": {},
	"rutine": {}, "rutiner": {}, "rutinen": {}, "veileder": {}, "veiledning": {}, "retningslinje": {}, "retningslinjer": {},
	"prosedyre": {}, "prosedyrer": {}, "årsmelding": {}, "årsrapport": {}, "kurs": {}, "opplæring": {}, "blankett": {},
}

func isTemplateOrGuidance(meta FileMetadata) bool {
	container := meta.FilePath
	if strings.TrimSpace(meta.ArchivePath) != "" {
		container = meta.ArchivePath
	}
	if index := strings.Index(container, "!"); index >= 0 {
		container = container[:index]
	}
	for _, word := range strings.FieldsFunc(strings.ToLower(container), func(r rune) bool {
		return !unicode.IsLetter(r)
	}) {
		if _, ok := templateWords[word]; ok {
			return true
		}
	}
	return false
}

func removeTag(tags []string, tag string) []string {
	out := tags[:0:0]
	for _, value := range tags {
		if !strings.EqualFold(strings.TrimSpace(value), tag) {
			out = append(out, value)
		}
	}
	return out
}

func ruleHasTag(rule rules.Rule, tag string) bool {
	for _, value := range rule.Tags {
		if strings.EqualFold(strings.TrimSpace(value), tag) {
			return true
		}
	}
	return false
}

func appendUniqueTag(tags []string, tag string) []string {
	for _, value := range tags {
		if strings.EqualFold(strings.TrimSpace(value), tag) {
			return tags
		}
	}
	return append(tags, tag)
}

// SensitiveFolderTracker collects, during one share walk, the folders matched
// by path rules and the files below them. The summary findings are built only
// from what the walk listed, sorted, so they are identical between runs and a
// resumed walk reproduces them.
type SensitiveFolderTracker struct {
	engine  *Engine
	folders map[string]*sensitiveFolder
	dropped int
}

type sensitiveFolder struct {
	match  folderMatch
	count  int
	sample []string
}

// NewSensitiveFolderTracker returns nil when no path rules are enabled.
func (e *Engine) NewSensitiveFolderTracker() *SensitiveFolderTracker {
	if e == nil || len(e.pathRules) == 0 {
		return nil
	}
	return &SensitiveFolderTracker{engine: e, folders: map[string]*sensitiveFolder{}}
}

// Observe records one listed file.
func (t *SensitiveFolderTracker) Observe(filePath string) {
	if t == nil {
		return
	}
	filePath = strings.ReplaceAll(filePath, `\`, "/")
	for _, match := range matchFolders(t.engine.pathRules, filePath) {
		key := match.rule.ID + "\x00" + strings.ToLower(match.root)
		folder := t.folders[key]
		if folder == nil {
			if len(t.folders) >= sensitiveFolderLimit {
				t.dropped++
				continue
			}
			folder = &sensitiveFolder{match: match}
			t.folders[key] = folder
		}
		folder.count++
		folder.add(filePath)
	}
}

// add keeps the lexicographically smallest file paths.
func (f *sensitiveFolder) add(filePath string) {
	index := sort.SearchStrings(f.sample, filePath)
	if index >= sensitiveFolderSampleSize {
		return
	}
	if index < len(f.sample) && f.sample[index] == filePath {
		return
	}
	f.sample = append(f.sample, "")
	copy(f.sample[index+1:], f.sample[index:])
	f.sample[index] = filePath
	if len(f.sample) > sensitiveFolderSampleSize {
		f.sample = f.sample[:sensitiveFolderSampleSize]
	}
}

// Dropped reports folders that were not tracked because of the limit.
func (t *SensitiveFolderTracker) Dropped() int {
	if t == nil {
		return 0
	}
	return t.dropped
}

// Findings builds one summary finding per matched folder. base carries the
// host and share context.
func (t *SensitiveFolderTracker) Findings(base FileMetadata) []Finding {
	if t == nil || len(t.folders) == 0 {
		return nil
	}
	keys := make([]string, 0, len(t.folders))
	for key := range t.folders {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]Finding, 0, len(keys))
	for _, key := range keys {
		out = append(out, t.folders[key].finding(base))
	}
	return out
}

func (f *sensitiveFolder) finding(base FileMetadata) Finding {
	meta := base
	meta.FilePath = f.match.root
	meta.Name = f.match.segment
	meta.Extension = ""
	meta.Size = 0
	meta.IsDir = false
	meta.Priority = 0
	meta.PriorityReason = ""
	meta.ArchivePath = ""
	meta.ArchiveMemberPath = ""

	noun := "files"
	if f.count == 1 {
		noun = "file"
	}
	var context strings.Builder
	fmt.Fprintf(&context, "%d %s below %s", f.count, noun, f.match.root)
	if f.count > len(f.sample) {
		fmt.Fprintf(&context, "; first %d:", len(f.sample))
	} else {
		context.WriteString(":")
	}
	for _, sample := range f.sample {
		context.WriteString("\n")
		context.WriteString(sample)
	}
	evidence := findingEvidence{
		SignalType:          "path",
		Match:               f.match.segment,
		MatchedText:         f.match.segment,
		MatchedTextRedacted: f.match.segment,
		Context:             context.String(),
		ContextRedacted:     context.String(),
	}
	finding := newFinding(f.match.rule, meta, evidence)
	finding.Tags = appendUniqueTag(finding.Tags, tagSensitiveSummary)
	return correlateFindings(meta, []Finding{finding})[0]
}

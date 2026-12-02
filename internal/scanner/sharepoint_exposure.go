package scanner

import (
	"fmt"
	"strings"

	"snablr/internal/rules"
	"snablr/internal/sharepoint"
)

// SharePoint exposure rule IDs.
const (
	SharePointAnonymousRuleID  = "sharepoint.site_anonymous_access"
	SharePointBroadGrantRuleID = "sharepoint.broad_permission_grant"
)

var sharePointAnonymousRule = rules.Rule{
	ID:          SharePointAnonymousRuleID,
	Name:        "SharePoint Site Readable Anonymously",
	Description: "The SharePoint site answered requests that carried no credentials.",
	Type:        rules.RuleTypePath,
	Severity:    rules.SeverityHigh,
	Confidence:  rules.ConfidenceHigh,
	Category:    "share-access",
	Tags:        []string{"sharepoint", "share-access", tagCredentialFreeShare, tagAlwaysFlag},
	Explanation: "Anyone who can reach the web application can read this site without an account, so every document and list in it is exposed to unauthenticated users.",
	Remediation: "Turn off anonymous access for the site (Site Settings > Site permissions > Anonymous Access) and, unless the site is meant to be public, for the web application zone in Central Administration.",
}

var sharePointBroadGrantRule = rules.Rule{
	ID:          SharePointBroadGrantRuleID,
	Name:        "SharePoint Content Shared With Everyone",
	Description: "A SharePoint site, library or list grants access to everyone or to all domain users.",
	Type:        rules.RuleTypePath,
	Severity:    rules.SeverityMedium,
	Confidence:  rules.ConfidenceHigh,
	Category:    "share-access",
	// Broad read access is normal for intranet content; it is review
	// material that explains why files in it are widely exposed.
	Tags:        []string{"sharepoint", "share-access", tagTriageReview},
	Explanation: "Every account in the domain (or everyone) can open the content below this point, so a sensitive file stored here is readable by all users.",
	Remediation: "Check that the content is meant for all users; otherwise break permission inheritance and grant access to the groups that need it instead of Everyone, All Users or Domain Users.",
}

// SharePointExposureFinding reports a SharePoint permission that opens
// content to everyone. base is the site's share context.
func SharePointExposureFinding(base FileMetadata, exposure sharepoint.Exposure) Finding {
	meta := base
	meta.FilePath = ShareRootPath
	if exposure.Path != "" {
		meta.FilePath = exposure.Path
	}
	meta.Name = base.Share
	meta.Extension, meta.Size, meta.IsDir = "", 0, true
	meta.Priority, meta.PriorityReason = 0, ""
	meta.ArchivePath, meta.ArchiveMemberPath = "", ""

	location := sharepoint.DisplayURL(base.Host, base.Share, exposure.Path)
	rule, match := sharePointBroadGrantRule, exposure.Principal
	var context string
	switch exposure.Kind {
	case sharepoint.ExposureAnonymous:
		rule, match = sharePointAnonymousRule, "anonymous"
		context = fmt.Sprintf("%s answered without credentials (anonymous access is on)", location)
	default:
		context = fmt.Sprintf("%s grants %s to %s", location, strings.Join(exposure.Roles, ", "), exposure.Principal)
	}
	finding := newFinding(rule, meta, findingEvidence{
		SignalType: "path", Match: match, MatchedText: match, MatchedTextRedacted: match,
		Context: context, ContextRedacted: context,
	})
	return correlateFindings(meta, []Finding{finding})[0]
}

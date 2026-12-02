package scanner

import (
	"fmt"
	"strings"

	"snablr/internal/rules"
	"snablr/internal/sharepoint"
)

// CredentialFreeShareRuleID identifies the finding for a share that a null
// session or guest logon could read.
const CredentialFreeShareRuleID = "smb.share_readable_without_credentials"

const tagCredentialFreeShare = "share:credential-free"

// ShareRootPath is the file path of a finding about a whole share. Every
// view renders it as the share root (\\host\share\).
const ShareRootPath = "/"

var credentialFreeShareRule = rules.Rule{
	ID:          CredentialFreeShareRuleID,
	Name:        "Share Readable Without Credentials",
	Description: "The share was listed and read through a null session or guest logon, without any account.",
	Type:        rules.RuleTypePath,
	Severity:    rules.SeverityHigh,
	Confidence:  rules.ConfidenceHigh,
	Category:    "share-access",
	// A share anyone on the network can read is actionable by itself,
	// whatever it holds.
	Tags:        []string{"smb", "share-access", tagCredentialFreeShare, tagAlwaysFlag},
	Explanation: "Anyone who can reach the server over SMB can read this share without an account, so every file in it is exposed to unauthenticated users on the network.",
	Remediation: "Remove anonymous and guest access: disable the Guest account and guest mapping (Samba 'map to guest', 'guest ok'), remove the share from NullSessionShares, disable 'Let Everyone permissions apply to anonymous users', and grant share and NTFS permissions to named groups only.",
}

// CredentialFreeShareFinding reports that the share in base was read
// without credentials. logon is how the scan logged on ("null session" or
// "guest"), granted is how the server granted the session (a guest logon
// may be granted as a full session when the user name exists), and origin
// is how the share was found.
func CredentialFreeShareFinding(base FileMetadata, logon, granted, origin string) Finding {
	meta := base
	meta.FilePath = ShareRootPath
	meta.Name = base.Share
	meta.Extension = ""
	meta.Size = 0
	meta.IsDir = true
	meta.Priority = 0
	meta.PriorityReason = ""
	meta.ArchivePath = ""
	meta.ArchiveMemberPath = ""

	var context strings.Builder
	location := fmt.Sprintf(`\\%s\%s`, base.Host, base.Share)
	if sharepoint.IsHost(base.Host) {
		location = sharepoint.DisplayURL(base.Host, base.Share, "")
	}
	article := "a"
	if strings.ContainsRune("aeiou", rune(strings.ToLower(logon + " ")[0])) {
		article = "an"
	}
	fmt.Fprintf(&context, "%s was read through %s %s", location, article, logon)
	if strings.TrimSpace(granted) != "" {
		fmt.Fprintf(&context, " (server granted: %s session)", granted)
	}
	if strings.TrimSpace(origin) != "" {
		fmt.Fprintf(&context, "; share %s", origin)
	}
	evidence := findingEvidence{
		SignalType:          "path",
		Match:               logon,
		MatchedText:         logon,
		MatchedTextRedacted: logon,
		Context:             context.String(),
		ContextRedacted:     context.String(),
	}
	finding := newFinding(credentialFreeShareRule, meta, evidence)
	return correlateFindings(meta, []Finding{finding})[0]
}

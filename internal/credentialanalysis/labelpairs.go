package credentialanalysis

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Password notes often list one account per line as "<system>: <user> / <password>":
//
//	vCenter: administrator@vsphere.local / S3cret!
//	firewall admin: fwadmin / Fw#2024
//
// The label names a system, not a field, so the assignment grammar cannot
// read it. The shape is accepted only with credential context: a credential
// word in the file name or in the label itself. Without that context the same
// shape is version pairs, ratios and paths, and nothing is harvested.

const labelledPairBasis = "labelled account / password line"

// labelledPairLine matches "<label>: <identity> / <password>" with exactly one
// spaced slash between two single tokens running to the end of the line.
var labelledPairLine = regexp.MustCompile(`(?m)^[ \t]*(?:[-*•][ \t]+)?([\p{L}][\p{L}\p{N} ()._@-]{0,47}?)[ \t]*:[ \t]+(\S+)[ \t]+/[ \t]+(\S+)[ \t]*\r?$`)

var labelledPairIdentity = regexp.MustCompile(`^[\p{L}\p{N}._@\\-]{2,64}$`)

// credentialLabelWords mark a line label as being about an account.
var credentialLabelWords = []string{"passord", "password", "passwd", "pwd", "kodeord", "cred", "login", "logon", "innlogging", "pålogging", "palogging", "konto", "account", "bruker", "user"}

// passwordFileWords mark a file name as a password list. Account words alone
// ("login-stats.txt", "users.txt") are not enough.
var passwordFileWords = []string{"passord", "password", "passwd", "pwd", "kodeord", "cred", "innlogging", "pålogging", "palogging"}

func containsAnyWord(text string, words []string) bool {
	lower := strings.ToLower(text)
	for _, word := range words {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

func harvestLabelledPairLines(filePath, text string, add func(Candidate)) {
	fileContext := containsAnyWord(credentialFileBase(filePath), passwordFileWords)
	for _, match := range labelledPairLine.FindAllStringSubmatch(text, -1) {
		label, identity, password := strings.TrimSpace(match[1]), match[2], match[3]
		if !fileContext && !containsAnyWord(label, credentialLabelWords) {
			continue
		}
		if !labelledPairIdentity.MatchString(identity) || !containsLetter(identity) || strings.EqualFold(identity, password) {
			continue
		}
		if !acceptsLabelledPairPassword(password, fileContext) {
			continue
		}
		add(Candidate{Verification: Confirmed, CredentialType: "password", Identity: identity, Value: password, ValidationBasis: labelledPairBasis})
	}
}

// acceptsLabelledPairPassword rejects values that are words rather than
// passwords ("read / write", "Monday / Friday"). An all-digit value (a PIN) is
// accepted only in a file whose name says it holds passwords.
func acceptsLabelledPairPassword(value string, fileContext bool) bool {
	if utf8.RuneCountInString(value) < 4 || strings.Contains(value, "://") || looksReferenceOrTemplate(value) {
		return false
	}
	letters, digits, upper, lower, other := 0, 0, 0, 0, 0
	for _, character := range value {
		switch {
		case unicode.IsLetter(character):
			letters++
			if unicode.IsUpper(character) {
				upper++
			} else {
				lower++
			}
		case unicode.IsDigit(character):
			digits++
		default:
			other++
		}
	}
	if letters == 0 {
		return fileContext && other == 0
	}
	return digits > 0 || other > 0 || (upper > 1 && lower > 0)
}

// delimitedHeaderRecordText renders a delimited table found in a plain text
// file. Unlike .csv/.tsv exports, only a table whose first row is a credential
// header (an identity column and a password column) is accepted; two-column
// label/value reading is left to CSV files.
func delimitedHeaderRecordText(text string) string {
	rows, ok := ParseDelimitedText(text)
	if !ok {
		return ""
	}
	if grid := normalizeGrid(rows); len(grid) < 2 || !isCredentialHeaderRow(grid[0]) {
		return ""
	}
	return RenderTableText(rows, "delimited")
}

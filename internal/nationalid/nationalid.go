// Package nationalid finds Norwegian national identity numbers
// (fødselsnummer, D-nummer, H-nummer) in text.
//
// A number is accepted only when both control digits are correct and the
// date part is a real date, so most 11-digit numbers (account numbers,
// order and phone numbers, IDs) are rejected. Random 11-digit numbers still
// pass about 1 in 3000 times; callers decide how much context a match needs.
package nationalid

import (
	"regexp"
	"strings"
	"unicode"
)

// Kind tells which register a number belongs to.
type Kind string

const (
	Fodselsnummer Kind = "fødselsnummer"
	DNummer       Kind = "D-nummer"
	HNummer       Kind = "H-nummer"
	// Synthetic numbers (month + 80) are issued for test environments
	// (Test-Norge, Skatteetaten) and identify no one.
	Synthetic Kind = "syntetisk"
)

// Match is one valid number found in text.
type Match struct {
	Number   string // the 11 digits, separators removed
	Raw      string // as written in the text
	Kind     Kind
	Line     int // 1-based
	Labelled bool
}

// Result summarises the numbers in one text.
type Result struct {
	Matches    []Match // valid numbers in order of appearance, unique by number
	Candidates int     // 11-digit candidates seen, valid or not
}

var weights1 = [9]int{3, 7, 6, 1, 8, 9, 4, 5, 2}
var weights2 = [10]int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2}

// Classify validates an 11-digit number and reports its kind.
func Classify(number string) (Kind, bool) {
	if len(number) != 11 {
		return "", false
	}
	var digits [11]int
	for i := 0; i < 11; i++ {
		c := number[i]
		if c < '0' || c > '9' {
			return "", false
		}
		digits[i] = int(c - '0')
	}
	if !controlDigitsValid(digits) {
		return "", false
	}
	day := digits[0]*10 + digits[1]
	month := digits[2]*10 + digits[3]
	kind := Fodselsnummer
	switch {
	case day > 40:
		kind = DNummer
		day -= 40
	}
	switch {
	case month > 80:
		month -= 80
		kind = Synthetic
	case month > 40:
		month -= 40
		if kind == Fodselsnummer {
			kind = HNummer
		}
	}
	if !validDayMonth(day, month) {
		return "", false
	}
	// A number that is all one digit passes the arithmetic for some
	// patterns but is never issued.
	if strings.Count(number, number[:1]) == 11 {
		return "", false
	}
	return kind, true
}

func controlDigitsValid(d [11]int) bool {
	sum := 0
	for i, w := range weights1 {
		sum += d[i] * w
	}
	k1 := 11 - sum%11
	if k1 == 11 {
		k1 = 0
	}
	if k1 == 10 || k1 != d[9] {
		return false
	}
	sum = 0
	for i, w := range weights2 {
		sum += d[i] * w
	}
	k2 := 11 - sum%11
	if k2 == 11 {
		k2 = 0
	}
	return k2 != 10 && k2 == d[10]
}

func validDayMonth(day, month int) bool {
	if month < 1 || month > 12 || day < 1 {
		return false
	}
	// February 29 is allowed: the century is not known from the number alone.
	days := [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	return day <= days[month]
}

// candidatePattern finds 11 digits written together or as "DDMMYY NNNNN" /
// "DDMMYY-NNNNN", not part of a longer number.
var candidatePattern = regexp.MustCompile(`(?:^|[^0-9.,])([0-9]{6}[ -]?[0-9]{5})(?:$|[^0-9]|[.,][^0-9]|[.,]$)`)

// labelWords name the number in Norwegian and English documents.
var labelPattern = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:fødselsnummer|fødselsnr|fodselsnummer|fodselsnr|personnummer|personnr|person-?id|fnr|f\.nr|pnr|d-?nummer|d-?nr|h-?nummer|ssn|national id(?:entity)? number|birth number)(?:[^\p{L}]|$)`)

// labelWindow is how far before a number, on the same line, a label counts.
const labelWindow = 60

// Find returns the valid numbers in text.
func Find(text string) Result {
	var result Result
	if !hasElevenDigits(text) {
		return result
	}
	lines := strings.Split(text, "\n")
	headerLabelled := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		headerLabelled = labelPattern.MatchString(line) && isDelimitedHeader(line)
		break
	}
	seen := map[string]bool{}
	for index, line := range lines {
		for _, loc := range candidatePattern.FindAllStringSubmatchIndex(line, -1) {
			raw := line[loc[2]:loc[3]]
			number := strings.NewReplacer(" ", "", "-", "").Replace(raw)
			result.Candidates++
			kind, ok := Classify(number)
			if !ok || seen[number] {
				continue
			}
			seen[number] = true
			labelled := headerLabelled
			if !labelled {
				start := loc[2] - labelWindow
				if start < 0 {
					start = 0
				}
				labelled = labelPattern.MatchString(line[start:loc[2]])
			}
			if !labelled && index > 0 {
				previous := strings.TrimSpace(lines[index-1])
				// A label on its own line (a form field above its value), not a
				// line that already holds its own number.
				labelled = previous != "" && len(previous) <= 80 && labelPattern.MatchString(previous) && !candidatePattern.MatchString(previous)
			}
			result.Matches = append(result.Matches, Match{Number: number, Raw: raw, Kind: kind, Line: index + 1, Labelled: labelled})
		}
	}
	return result
}

// isDelimitedHeader reports a table header line: several fields separated by
// ; , tab or |.
func isDelimitedHeader(line string) bool {
	for _, sep := range []string{";", "\t", "|", ","} {
		if strings.Count(line, sep) >= 1 && !strings.Contains(line, ". ") {
			return true
		}
	}
	return false
}

func hasElevenDigits(text string) bool {
	run := 0
	for _, r := range text {
		switch {
		case unicode.IsDigit(r):
			// "DDMMYY NNNNN" has a run of at least five digits as well.
			run++
			if run >= 5 {
				return true
			}
		default:
			run = 0
		}
	}
	return false
}

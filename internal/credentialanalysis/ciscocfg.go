package credentialanalysis

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

// Cisco IOS configurations (running-config backups, TFTP archives) keep local
// accounts, the enable password, SNMP communities and AAA server keys. Type 0
// is plaintext and type 7 is a reversible obfuscation with a published key, so
// both are recovered and confirmed. Type 5, 8 and 9 are one-way hashes and are
// kept as review material for offline cracking.
//
// The lines are read only from text that looks like an IOS configuration, so
// tutorials and notes quoting a single command are not parsed.

const (
	ciscoPlainBasis  = "Cisco IOS configuration (plaintext)"
	ciscoType7Basis  = "Cisco IOS configuration (type 7 decoded)"
	ciscoSNMPBasis   = "Cisco IOS SNMP community"
	ciscoHashReason  = "Cisco IOS one-way password hash; crack offline"
	ciscoType7Xlat   = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
	ciscoMinMarkers  = 3
	ciscoMaxSecretLn = 128
)

var (
	ciscoMarkerPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?m)^hostname \S+\s*$`),
		regexp.MustCompile(`(?m)^version \d+\.\d+\s*$`),
		regexp.MustCompile(`(?m)^interface \S+`),
		regexp.MustCompile(`(?m)^line (?:vty|con|aux) \d`),
		regexp.MustCompile(`(?m)^end\s*$`),
		regexp.MustCompile(`(?m)^!\s*$`),
		regexp.MustCompile(`(?m)^(?:no )?service password-encryption\s*$`),
		regexp.MustCompile(`(?m)^ip route \S`),
		regexp.MustCompile(`(?m)^router (?:ospf|eigrp|bgp|rip)\b`),
	}

	// "enable password [0|7] X" and "enable secret [0|5|8|9] X".
	ciscoEnableLine = regexp.MustCompile(`(?m)^[ \t]*enable (password|secret)(?: level \d+)?(?:[ \t]+(\d))?[ \t]+(\S+)[ \t]*\r?$`)
	// "username U [privilege N] password|secret [type] X".
	ciscoUsernameLine = regexp.MustCompile(`(?m)^[ \t]*username (\S+)(?:[ \t]+privilege \d+)?(?:[ \t]+algorithm-type \S+)?[ \t]+(password|secret)(?:[ \t]+(\d))?[ \t]+(\S+)[ \t]*\r?$`)
	// "snmp-server community C [view V] [RO|RW] [acl]".
	ciscoSNMPLine = regexp.MustCompile(`(?m)^[ \t]*snmp-server community (\S+)(?:[ \t]+view \S+)?(?:[ \t]+(RO|RW|ro|rw))?\b`)
	// "tacacs-server key [7] X", "radius-server key [7] X", and the "key" line
	// of a "tacacs server"/"radius server" block.
	ciscoServerKeyLine = regexp.MustCompile(`(?m)^[ \t]*(?:(tacacs|radius)-server(?: host \S+)?[ \t]+key|[ \t]+key)(?:[ \t]+(\d))?[ \t]+(\S+)[ \t]*\r?$`)
	ciscoServerBlock   = regexp.MustCompile(`(?m)^(tacacs|radius) server \S+`)
)

func looksCiscoConfig(text string) bool {
	markers := 0
	for _, pattern := range ciscoMarkerPatterns {
		if pattern.MatchString(text) {
			markers++
			if markers >= ciscoMinMarkers {
				return true
			}
		}
	}
	return false
}

func harvestCiscoConfig(text string, add func(Candidate)) {
	if !looksCiscoConfig(text) {
		return
	}
	for _, match := range ciscoEnableLine.FindAllStringSubmatch(text, -1) {
		addCiscoSecret("enable", "password", match[1], match[2], match[3], add)
	}
	for _, match := range ciscoUsernameLine.FindAllStringSubmatch(text, -1) {
		addCiscoSecret(match[1], "password", match[2], match[3], match[4], add)
	}
	for _, match := range ciscoSNMPLine.FindAllStringSubmatch(text, -1) {
		community := match[1]
		access := strings.ToUpper(match[2])
		if access == "" {
			access = "RO"
		}
		add(Candidate{Verification: Confirmed, CredentialType: "secret", Identity: "snmp-" + strings.ToLower(access), Value: community, ValidationBasis: ciscoSNMPBasis + " (" + access + ")"})
	}
	inServerBlock := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if block := ciscoServerBlock.FindStringSubmatch(line); block != nil {
			inServerBlock = true
			continue
		}
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if !indented {
			inServerBlock = false
		}
		match := ciscoServerKeyLine.FindStringSubmatch(line)
		if match == nil || (match[1] == "" && !inServerBlock) {
			continue
		}
		addCiscoSecret("aaa-server", "secret", "password", match[2], match[3], add)
	}
}

// addCiscoSecret recovers one secret by its Cisco encryption type.
func addCiscoSecret(identity, credentialType, keyword, encryption, value string, add func(Candidate)) {
	if len(value) > ciscoMaxSecretLn {
		return
	}
	switch encryption {
	case "", "0":
		// "enable secret X" without a type stores X hashed; the configuration
		// only shows a bare value when it is the plaintext being entered.
		add(Candidate{Verification: Confirmed, CredentialType: credentialType, Identity: identity, Value: value, ValidationBasis: ciscoPlainBasis})
	case "7":
		if keyword == "secret" {
			return
		}
		plain, ok := decodeCiscoType7(value)
		if !ok {
			return
		}
		add(Candidate{Verification: Confirmed, CredentialType: credentialType, Identity: identity, Value: plain, ValidationBasis: ciscoType7Basis})
	case "5", "8", "9":
		if !strings.HasPrefix(value, "$") {
			return
		}
		add(Candidate{Verification: Review, CredentialType: "hash", Identity: identity, Value: value, ReviewReasons: []string{ciscoHashReason + " (type " + encryption + ")"}})
	}
}

// decodeCiscoType7 reverses the type 7 obfuscation: two decimal digits give
// the offset into the published key, then each hex byte is XORed with the key.
func decodeCiscoType7(encoded string) (string, bool) {
	if len(encoded) < 4 || len(encoded)%2 != 0 {
		return "", false
	}
	offset, err := strconv.Atoi(encoded[:2])
	if err != nil || offset > 15 {
		return "", false
	}
	raw, err := hex.DecodeString(encoded[2:])
	if err != nil {
		return "", false
	}
	plain := make([]byte, len(raw))
	for index, value := range raw {
		character := value ^ ciscoType7Xlat[(offset+index)%len(ciscoType7Xlat)]
		if character < 0x20 || character > 0x7e {
			return "", false
		}
		plain[index] = character
	}
	return string(plain), true
}

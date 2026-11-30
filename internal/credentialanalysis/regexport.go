package credentialanalysis

import (
	"regexp"
	"strings"
)

// Registry Editor exports write string values as "Name"="Value" under a
// [key] header. The assignment grammar needs an unquoted name, so string
// values are rewritten as Name="Value" inside their key's section; the line
// harvester then pairs DefaultUserName/DefaultPassword and similar fields
// within one key only. Binary, DWORD and expandable (hex) values are skipped,
// and so are VNC and TeamViewer keys, whose encrypted values are decrypted by
// harvestRegistryRemoteStores.
var registryStringValue = regexp.MustCompile(`^"((?:[^"\\]|\\.)+)"="((?:[^"\\]|\\.)*)"$`)

func registryAssignmentText(text string) string {
	var builder strings.Builder
	skipKey := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			lower := strings.ToLower(line)
			skipKey = strings.Contains(lower, "vnc") || strings.Contains(lower, "teamviewer")
			builder.WriteString(line)
			builder.WriteByte('\n')
			continue
		}
		if skipKey {
			continue
		}
		match := registryStringValue.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		name, value := unescapeRegistryString(match[1]), unescapeRegistryString(match[2])
		if value == "" || strings.ContainsAny(name, "=\"") || strings.ContainsAny(value, "\"'") {
			continue
		}
		builder.WriteString(name)
		builder.WriteString(`="`)
		builder.WriteString(value)
		builder.WriteString("\"\n")
	}
	return builder.String()
}

func unescapeRegistryString(value string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(value)
}

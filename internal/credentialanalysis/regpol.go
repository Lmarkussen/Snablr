package credentialanalysis

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// Group Policy registry settings (SYSVOL\Policies\{GUID}\Machine|User\Registry.pol)
// use the binary PReg format: an 8-byte header ("PReg", version 1) followed by
// records written in UTF-16LE as
//
//	[key;value name;type;size;data]
//
// where type and size are little-endian DWORDs. String values (REG_SZ and
// REG_EXPAND_SZ) are rendered as one section per key and read with the same
// per-key field harvester as Registry Editor exports, so a policy that pushes
// autologon (DefaultUserName/DefaultPassword) or an application account is
// recovered. Policy control entries ("**del.", "**DeleteValues", ...) carry no
// value and are skipped.

var registryPolicyHeader = []byte{'P', 'R', 'e', 'g', 1, 0, 0, 0}

const (
	registryPolicyMaxRecords = 4096
	regSZ                    = 1
	regExpandSZ              = 2
)

func isRegistryPolicy(content []byte) bool {
	return bytes.HasPrefix(content, registryPolicyHeader)
}

type registryPolicyValue struct {
	key, name, value string
}

func harvestRegistryPolicy(content []byte, add func(Candidate)) {
	values := parseRegistryPolicy(content)
	if len(values) == 0 {
		return
	}
	var builder strings.Builder
	currentKey := ""
	for _, entry := range values {
		if entry.key != currentKey {
			currentKey = entry.key
			builder.WriteString("[" + entry.key + "]\n")
		}
		builder.WriteString(entry.name + `="` + entry.value + "\"\n")
	}
	harvestLines(builder.String(), add)
}

// parseRegistryPolicy returns the string values of a PReg file in file
// order. Malformed or truncated records end the parse.
func parseRegistryPolicy(content []byte) []registryPolicyValue {
	if !isRegistryPolicy(content) {
		return nil
	}
	data := content[len(registryPolicyHeader):]
	var out []registryPolicyValue
	for records := 0; records < registryPolicyMaxRecords && len(data) >= 2; records++ {
		if !hasUTF16Char(data, '[') {
			return out
		}
		data = data[2:]
		key, rest, ok := readUTF16Field(data)
		if !ok {
			return out
		}
		name, rest, ok := readUTF16Field(rest)
		if !ok || len(rest) < 12 {
			return out
		}
		valueType := binary.LittleEndian.Uint32(rest[0:4])
		if !hasUTF16Char(rest[4:], ';') {
			return out
		}
		size := binary.LittleEndian.Uint32(rest[6:10])
		if !hasUTF16Char(rest[10:], ';') {
			return out
		}
		rest = rest[12:]
		if uint64(size) > uint64(len(rest)) {
			return out
		}
		payload := rest[:size]
		rest = rest[size:]
		if !hasUTF16Char(rest, ']') {
			return out
		}
		data = rest[2:]
		if (valueType != regSZ && valueType != regExpandSZ) || name == "" || strings.HasPrefix(name, "**") {
			continue
		}
		value := strings.TrimSpace(decodeUTF16(payload))
		if value == "" || strings.ContainsAny(value, "\"\r\n") || strings.ContainsAny(name, "=\"[]\r\n") || strings.ContainsAny(key, "[]\r\n") {
			continue
		}
		out = append(out, registryPolicyValue{key: key, name: name, value: value})
	}
	return out
}

func hasUTF16Char(data []byte, character byte) bool {
	return len(data) >= 2 && data[0] == character && data[1] == 0
}

// readUTF16Field reads a null-terminated UTF-16LE string followed by the ";"
// separator.
func readUTF16Field(data []byte) (string, []byte, bool) {
	for index := 0; index+1 < len(data); index += 2 {
		if data[index] == 0 && data[index+1] == 0 {
			if !hasUTF16Char(data[index+2:], ';') {
				return "", nil, false
			}
			return decodeUTF16(data[:index]), data[index+4:], true
		}
	}
	return "", nil, false
}

func decodeUTF16(data []byte) string {
	units := make([]uint16, 0, len(data)/2)
	for index := 0; index+1 < len(data); index += 2 {
		unit := binary.LittleEndian.Uint16(data[index:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}

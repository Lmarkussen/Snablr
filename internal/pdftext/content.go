package pdftext

import (
	"bytes"
	"strconv"
	"strings"
)

// interpret runs the text operators of one content stream and appends the
// text to out. Positioning is reduced to line breaks and word spaces.
func interpret(content []byte, fonts map[string]*font, out *strings.Builder, maxText int) {
	var (
		operands [][]byte
		current  *font
		line     strings.Builder
	)
	flush := func() {
		text := strings.TrimRight(line.String(), " ")
		if strings.TrimSpace(text) != "" {
			out.WriteString(text)
			out.WriteString("\n")
		}
		line.Reset()
	}
	space := func() {
		s := line.String()
		if s != "" && !strings.HasSuffix(s, " ") {
			line.WriteString(" ")
		}
	}
	show := func(raw []byte) {
		line.WriteString(current.decode(raw))
	}

	i := 0
	for i < len(content) && out.Len() < maxText {
		i = skipSpace(content, i)
		if i >= len(content) {
			break
		}
		c := content[i]
		switch {
		case c == '(':
			end := skipLiteral(content, i)
			operands = append(operands, append([]byte{'('}, unescapeLiteral(content[i+1:min(end, len(content))])...))
			i = end + 1
		case c == '<' && i+1 < len(content) && content[i+1] == '<':
			end := matchDict(content, i)
			if end < 0 {
				return
			}
			operands = append(operands, content[i:end])
			i = end
		case c == '<':
			end := bytes.IndexByte(content[i:], '>')
			if end < 0 {
				return
			}
			decoded, _ := asciiHex(content[i+1 : i+end])
			operands = append(operands, append([]byte{'('}, decoded...))
			i += end + 1
		case c == '[':
			end := skipValue(content, i)
			operands = append(operands, content[i:end])
			i = end
		case c == '/':
			end := skipValue(content, i)
			operands = append(operands, content[i:end])
			i = end
		case c == ']' || c == '>' || c == ')' || c == '{' || c == '}':
			i++
		default:
			end := i
			for end < len(content) && !isSpace(content[end]) && !isDelimiter(content[end]) {
				end++
			}
			if end == i {
				i++
				continue
			}
			token := content[i:end]
			i = end
			if isNumber(token) {
				operands = append(operands, token)
				continue
			}
			switch string(token) {
			case "Tf":
				if len(operands) >= 2 {
					name := strings.TrimPrefix(string(operands[len(operands)-2]), "/")
					current = fonts[name]
				}
			case "Tj":
				if n := len(operands); n > 0 {
					show(stringOperand(operands[n-1]))
				}
			case "'":
				flush()
				if n := len(operands); n > 0 {
					show(stringOperand(operands[n-1]))
				}
			case "\"":
				flush()
				if n := len(operands); n > 0 {
					show(stringOperand(operands[n-1]))
				}
			case "TJ":
				if n := len(operands); n > 0 {
					showArray(operands[n-1], current, &line, space)
				}
			case "T*":
				flush()
			case "Td", "TD":
				if n := len(operands); n >= 2 {
					ty, _ := strconv.ParseFloat(string(operands[n-1]), 64)
					tx, _ := strconv.ParseFloat(string(operands[n-2]), 64)
					if ty != 0 {
						flush()
					} else if tx > 0 {
						space()
					}
				}
			case "Tm":
				flush()
			case "ET":
				flush()
			case "BI":
				// Inline image: skip its binary data up to "EI".
				if stop := bytes.Index(content[i:], []byte("EI")); stop >= 0 {
					i += stop + 2
				} else {
					i = len(content)
				}
			}
			operands = operands[:0]
		}
	}
	flush()
}

// showArray handles a TJ array: strings and kerning numbers; a large negative
// adjustment is the space between words.
func showArray(array []byte, current *font, line *strings.Builder, space func()) {
	array = bytes.TrimSpace(array)
	array = bytes.TrimPrefix(array, []byte("["))
	array = bytes.TrimSuffix(array, []byte("]"))
	i := 0
	for i < len(array) {
		i = skipSpace(array, i)
		if i >= len(array) {
			break
		}
		switch array[i] {
		case '(':
			end := skipLiteral(array, i)
			line.WriteString(current.decode(unescapeLiteral(array[i+1 : min(end, len(array))])))
			i = end + 1
		case '<':
			end := bytes.IndexByte(array[i:], '>')
			if end < 0 {
				return
			}
			decoded, _ := asciiHex(array[i+1 : i+end])
			line.WriteString(current.decode(decoded))
			i += end + 1
		default:
			end := i
			for end < len(array) && !isSpace(array[end]) && array[end] != '(' && array[end] != '<' {
				end++
			}
			if value, err := strconv.ParseFloat(string(array[i:end]), 64); err == nil && value < -200 {
				space()
			}
			if end == i {
				end++
			}
			i = end
		}
	}
}

func stringOperand(operand []byte) []byte {
	if len(operand) > 0 && operand[0] == '(' {
		return operand[1:]
	}
	return nil
}

func isNumber(token []byte) bool {
	if len(token) == 0 {
		return false
	}
	for _, c := range token {
		if !(c >= '0' && c <= '9') && c != '.' && c != '-' && c != '+' {
			return false
		}
	}
	return true
}

// unescapeLiteral decodes the escapes of a PDF literal string body.
func unescapeLiteral(raw []byte) []byte {
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' || i+1 >= len(raw) {
			out = append(out, c)
			continue
		}
		i++
		switch e := raw[i]; e {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
		case '\n':
		default:
			if e >= '0' && e <= '7' {
				value := 0
				j := i
				for ; j < len(raw) && j < i+3 && raw[j] >= '0' && raw[j] <= '7'; j++ {
					value = value*8 + int(raw[j]-'0')
				}
				out = append(out, byte(value))
				i = j - 1
				continue
			}
			out = append(out, e)
		}
	}
	return out
}

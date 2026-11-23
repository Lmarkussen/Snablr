package pdftext

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// font maps character codes of one font to text.
type font struct {
	width   int               // bytes per code: 1 or 2
	unicode map[uint32]string // from the ToUnicode CMap
	simple  [256]rune         // simple-font encoding, 0 = unknown
}

func (f *font) decode(raw []byte) string {
	if f == nil {
		return decodeWinAnsi(raw)
	}
	var b strings.Builder
	if f.width == 2 {
		for i := 0; i+1 < len(raw); i += 2 {
			code := uint32(raw[i])<<8 | uint32(raw[i+1])
			if text, ok := f.unicode[code]; ok {
				b.WriteString(text)
			}
		}
		return b.String()
	}
	for _, c := range raw {
		if text, ok := f.unicode[uint32(c)]; ok {
			b.WriteString(text)
			continue
		}
		if r := f.simple[c]; r != 0 {
			b.WriteRune(r)
			continue
		}
		b.WriteRune(winAnsi(c))
	}
	return b.String()
}

func (d *document) loadFont(dict []byte) *font {
	f := &font{width: 1}
	if dict == nil {
		return f
	}
	for i := range f.simple {
		f.simple[i] = winAnsi(byte(i))
	}
	if hasName(dict, "/Subtype", "Type0") {
		f.width = 2
	}
	switch encoding := dictValue(dict, "/Encoding"); {
	case bytes.Equal(encoding, []byte("/MacRomanEncoding")):
		for i := 128; i < 256; i++ {
			f.simple[i] = macRoman[i-128]
		}
	case encoding != nil && !bytes.HasPrefix(encoding, []byte("/")):
		d.applyDifferences(f, d.resolveDict(encoding))
	}
	if number, ok := refNumber(dictValue(dict, "/ToUnicode")); ok {
		if data, ok := d.streamData(number); ok {
			width, mapping := parseCMap(data)
			f.unicode = mapping
			if width > 0 {
				f.width = width
			}
		}
	}
	return f
}

func (d *document) applyDifferences(f *font, encoding []byte) {
	if encoding == nil {
		return
	}
	if bytes.Contains(dictValue(encoding, "/BaseEncoding"), []byte("MacRoman")) {
		for i := 128; i < 256; i++ {
			f.simple[i] = macRoman[i-128]
		}
	}
	diffs := dictValue(encoding, "/Differences")
	if diffs == nil {
		return
	}
	code := 0
	for _, token := range strings.Fields(strings.NewReplacer("[", " ", "]", " ", "/", " /").Replace(string(diffs))) {
		if strings.HasPrefix(token, "/") {
			if code >= 0 && code < 256 {
				if r, ok := glyphRune(token[1:]); ok {
					f.simple[code] = r
				}
			}
			code++
			continue
		}
		if n, err := strconv.Atoi(token); err == nil {
			code = n
		}
	}
}

var (
	cmapRangePattern = regexp.MustCompile(`(?s)begincodespacerange(.*?)endcodespacerange`)
	cmapCharPattern  = regexp.MustCompile(`(?s)beginbfchar(.*?)endbfchar`)
	cmapRangeBlock   = regexp.MustCompile(`(?s)beginbfrange(.*?)endbfrange`)
	hexToken         = regexp.MustCompile(`<([0-9A-Fa-f\s]*)>`)
	rangeEntry       = regexp.MustCompile(`<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*(<[0-9A-Fa-f\s]*>|\[[^\]]*\])`)
)

// parseCMap reads a ToUnicode CMap: the code width and code -> text.
func parseCMap(data []byte) (int, map[uint32]string) {
	mapping := map[uint32]string{}
	width := 0
	if m := cmapRangePattern.FindSubmatch(data); m != nil {
		if tokens := hexToken.FindAllSubmatch(m[1], 1); len(tokens) > 0 {
			width = len(cleanHex(tokens[0][1])) / 2
		}
	}
	for _, block := range cmapCharPattern.FindAllSubmatch(data, -1) {
		tokens := hexToken.FindAllSubmatch(block[1], -1)
		for i := 0; i+1 < len(tokens); i += 2 {
			src := cleanHex(tokens[i][1])
			if width == 0 {
				width = len(src) / 2
			}
			mapping[hexCode(src)] = utf16Text(cleanHex(tokens[i+1][1]))
		}
	}
	for _, block := range cmapRangeBlock.FindAllSubmatch(data, -1) {
		for _, entry := range rangeEntry.FindAllSubmatch(block[1], -1) {
			lo, hi := hexCode(cleanHex(entry[1])), hexCode(cleanHex(entry[2]))
			if hi < lo || hi-lo > 65535 {
				continue
			}
			if width == 0 {
				width = len(cleanHex(entry[1])) / 2
			}
			if bytes.HasPrefix(entry[3], []byte("[")) {
				for i, item := range hexToken.FindAllSubmatch(entry[3], -1) {
					if lo+uint32(i) > hi {
						break
					}
					mapping[lo+uint32(i)] = utf16Text(cleanHex(item[1]))
				}
				continue
			}
			dst := cleanHex(bytes.Trim(entry[3], "<>"))
			start := []rune(utf16Text(dst))
			if len(start) == 0 {
				continue
			}
			for code := lo; code <= hi; code++ {
				runes := append([]rune{}, start...)
				runes[len(runes)-1] += rune(code - lo)
				mapping[code] = string(runes)
			}
		}
	}
	if width > 2 {
		width = 2
	}
	return width, mapping
}

func cleanHex(raw []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if isHex(byte(r)) {
			return r
		}
		return -1
	}, raw)
}

func hexCode(h []byte) uint32 {
	var code uint32
	for _, c := range h {
		code <<= 4
		switch {
		case c >= '0' && c <= '9':
			code |= uint32(c - '0')
		case c >= 'a' && c <= 'f':
			code |= uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			code |= uint32(c-'A') + 10
		}
	}
	return code
}

func utf16Text(h []byte) string {
	if len(h)%2 == 1 {
		h = append(h, '0')
	}
	raw := make([]byte, len(h)/2)
	if _, err := hex.Decode(raw, h); err != nil {
		return ""
	}
	if len(raw) == 1 {
		return string(rune(raw[0]))
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
	}
	return string(utf16.Decode(units))
}

// cp1252 positions 0x80-0x9F.
var cp1252High = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

func winAnsi(c byte) rune {
	switch {
	case c >= 0x80 && c <= 0x9F:
		if r := cp1252High[c-0x80]; r != 0 {
			return r
		}
		return ' '
	case c < 0x20 && c != '\t':
		return ' '
	default:
		return rune(c)
	}
}

func decodeWinAnsi(raw []byte) string {
	var b strings.Builder
	for _, c := range raw {
		b.WriteRune(winAnsi(c))
	}
	return b.String()
}

// macRoman positions 0x80-0xFF (Norwegian letters and common punctuation).
var macRoman = func() [128]rune {
	var table [128]rune
	for i := range table {
		table[i] = ' '
	}
	set := map[int]rune{
		0x80: 'Ä', 0x81: 'Å', 0x82: 'Ç', 0x83: 'É', 0x84: 'Ñ', 0x85: 'Ö', 0x86: 'Ü', 0x87: 'á', 0x88: 'à', 0x89: 'â',
		0x8A: 'ä', 0x8B: 'ã', 0x8C: 'å', 0x8D: 'ç', 0x8E: 'é', 0x8F: 'è', 0x90: 'ê', 0x91: 'ë', 0x92: 'í', 0x93: 'ì',
		0x94: 'î', 0x95: 'ï', 0x96: 'ñ', 0x97: 'ó', 0x98: 'ò', 0x99: 'ô', 0x9A: 'ö', 0x9B: 'õ', 0x9C: 'ú', 0x9D: 'ù',
		0x9E: 'û', 0x9F: 'ü', 0xAE: 'Æ', 0xAF: 'Ø', 0xBE: 'æ', 0xBF: 'ø', 0xCA: ' ', 0xD0: '–', 0xD1: '—',
		0xD2: '“', 0xD3: '”', 0xD4: '‘', 0xD5: '’',
	}
	for code, r := range set {
		table[code-0x80] = r
	}
	return table
}()

// glyphNames covers the glyphs Norwegian text needs beyond plain letters.
var glyphNames = map[string]rune{
	"space": ' ', "exclam": '!', "quotedbl": '"', "numbersign": '#', "dollar": '$', "percent": '%',
	"ampersand": '&', "quotesingle": '\'', "quoteright": '’', "quoteleft": '‘', "parenleft": '(', "parenright": ')',
	"asterisk": '*', "plus": '+', "comma": ',', "hyphen": '-', "period": '.', "slash": '/', "colon": ':',
	"semicolon": ';', "less": '<', "equal": '=', "greater": '>', "question": '?', "at": '@',
	"bracketleft": '[', "backslash": '\\', "bracketright": ']', "underscore": '_', "endash": '–', "emdash": '—',
	"zero": '0', "one": '1', "two": '2', "three": '3', "four": '4', "five": '5', "six": '6', "seven": '7', "eight": '8', "nine": '9',
	"ae": 'æ', "AE": 'Æ', "oslash": 'ø', "Oslash": 'Ø', "aring": 'å', "Aring": 'Å',
	"adieresis": 'ä', "Adieresis": 'Ä', "odieresis": 'ö', "Odieresis": 'Ö', "udieresis": 'ü', "Udieresis": 'Ü',
	"eacute": 'é', "Eacute": 'É', "egrave": 'è', "aacute": 'á', "oacute": 'ó', "section": '§', "bullet": '•',
}

func glyphRune(name string) (rune, bool) {
	if len(name) == 1 {
		return rune(name[0]), true
	}
	if r, ok := glyphNames[name]; ok {
		return r, true
	}
	if strings.HasPrefix(name, "uni") && len(name) == 7 {
		if v, err := strconv.ParseUint(name[3:], 16, 32); err == nil {
			return rune(v), true
		}
	}
	return 0, false
}

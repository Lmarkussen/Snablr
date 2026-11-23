package pdftext

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
)

// dictValue returns the raw value of a top-level key in a dictionary.
func dictValue(dict []byte, key string) []byte {
	if len(dict) < 4 || !bytes.HasPrefix(bytes.TrimSpace(dict), []byte("<<")) {
		return nil
	}
	dict = bytes.TrimSpace(dict)
	i := 2
	for i < len(dict) {
		i = skipSpace(dict, i)
		if i >= len(dict) || dict[i] == '>' {
			return nil
		}
		if dict[i] != '/' {
			// Malformed: skip one value.
			i = skipValue(dict, i)
			continue
		}
		nameEnd := i + 1
		for nameEnd < len(dict) && !isDelimiter(dict[nameEnd]) && !isSpace(dict[nameEnd]) {
			nameEnd++
		}
		name := string(dict[i:nameEnd])
		valueStart := skipSpace(dict, nameEnd)
		valueEnd := skipValue(dict, valueStart)
		if name == key {
			return bytes.TrimSpace(dict[valueStart:valueEnd])
		}
		i = valueEnd
	}
	return nil
}

var refPattern = regexp.MustCompile(`^(\d+)\s+(\d+)\s+R`)

// skipValue returns the index after the value starting at i. A value may be
// a reference "N G R".
func skipValue(data []byte, i int) int {
	if i >= len(data) {
		return i
	}
	switch c := data[i]; {
	case c == '<' && i+1 < len(data) && data[i+1] == '<':
		if end := matchDict(data, i); end > 0 {
			return end
		}
		return len(data)
	case c == '<':
		for i < len(data) && data[i] != '>' {
			i++
		}
		return i + 1
	case c == '(':
		return skipLiteral(data, i) + 1
	case c == '[':
		depth := 0
		for j := i; j < len(data); j++ {
			switch data[j] {
			case '(':
				j = skipLiteral(data, j)
			case '<':
				if j+1 < len(data) && data[j+1] == '<' {
					if end := matchDict(data, j); end > 0 {
						j = end - 1
					}
				}
			case '[':
				depth++
			case ']':
				depth--
				if depth == 0 {
					return j + 1
				}
			}
		}
		return len(data)
	case c == '/':
		j := i + 1
		for j < len(data) && !isDelimiter(data[j]) && !isSpace(data[j]) {
			j++
		}
		return j
	default:
		if m := refPattern.FindIndex(data[i:]); m != nil {
			return i + m[1]
		}
		j := i
		for j < len(data) && !isDelimiter(data[j]) && !isSpace(data[j]) {
			j++
		}
		if j == i {
			j++
		}
		return j
	}
}

func skipSpace(data []byte, i int) int {
	for i < len(data) {
		if isSpace(data[i]) {
			i++
			continue
		}
		if data[i] == '%' {
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		break
	}
	return i
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0
}

func isDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func directInt(dict []byte, key string) (int, bool) {
	value := dictValue(dict, key)
	if value == nil || refPattern.Match(value) {
		return 0, false
	}
	n, err := strconv.Atoi(string(value))
	return n, err == nil
}

func hasName(dict []byte, key, name string) bool {
	value := dictValue(dict, key)
	return bytes.Equal(value, []byte("/"+name))
}

func refNumber(value []byte) (int, bool) {
	m := refPattern.FindSubmatch(bytes.TrimSpace(value))
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m[1]))
	return n, err == nil
}

// resolveDict returns a dictionary given inline or as a reference.
func (d *document) resolveDict(value []byte) []byte {
	value = bytes.TrimSpace(value)
	if number, ok := refNumber(value); ok {
		if obj := d.objects[number]; obj != nil {
			if obj.dict != nil {
				return obj.dict
			}
			return obj.body
		}
		return nil
	}
	if bytes.HasPrefix(value, []byte("<<")) {
		return value
	}
	return nil
}

// arrayRefs returns the object numbers referenced in an array (or a single
// reference).
var arrayRefPattern = regexp.MustCompile(`(\d+)\s+(\d+)\s+R`)

func (d *document) refsOf(value []byte) []int {
	value = bytes.TrimSpace(value)
	if number, ok := refNumber(value); ok {
		if obj := d.objects[number]; obj != nil && obj.stream == nil && bytes.HasPrefix(bytes.TrimSpace(obj.body), []byte("[")) {
			value = obj.body // an indirect array
		} else {
			return []int{number}
		}
	}
	var out []int
	for _, m := range arrayRefPattern.FindAllSubmatch(value, -1) {
		if n, err := strconv.Atoi(string(m[1])); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// pages returns page object numbers in document order when the page tree is
// intact, otherwise every page object in number order.
func (d *document) pages() []int {
	var root []byte
	for _, obj := range d.objects {
		if hasName(obj.dict, "/Type", "Catalog") {
			root = obj.dict
			break
		}
	}
	var ordered []int
	if root != nil {
		if pagesRef, ok := refNumber(dictValue(root, "/Pages")); ok {
			seen := map[int]bool{}
			var walk func(int, int)
			walk = func(number, depth int) {
				if seen[number] || depth > 64 {
					return
				}
				seen[number] = true
				obj := d.objects[number]
				if obj == nil {
					return
				}
				if hasName(obj.dict, "/Type", "Page") {
					ordered = append(ordered, number)
					return
				}
				for _, kid := range d.refsOf(dictValue(obj.dict, "/Kids")) {
					walk(kid, depth+1)
				}
			}
			walk(pagesRef, 0)
		}
	}
	if len(ordered) > 0 {
		return ordered
	}
	for number, obj := range d.objects {
		if hasName(obj.dict, "/Type", "Page") {
			ordered = append(ordered, number)
		}
	}
	sort.Ints(ordered)
	return ordered
}

func (d *document) contentRefs(page int) []int {
	obj := d.objects[page]
	if obj == nil {
		return nil
	}
	return d.refsOf(dictValue(obj.dict, "/Contents"))
}

// pageResources returns the page's resource dictionary, inherited from the
// page tree when the page has none.
func (d *document) pageResources(page int) []byte {
	number := page
	for depth := 0; depth < 64; depth++ {
		obj := d.objects[number]
		if obj == nil {
			return nil
		}
		if value := dictValue(obj.dict, "/Resources"); value != nil {
			return d.resolveDict(value)
		}
		parent, ok := refNumber(dictValue(obj.dict, "/Parent"))
		if !ok {
			return nil
		}
		number = parent
	}
	return nil
}

func (d *document) pageFonts(page int) map[string]*font {
	fonts := map[string]*font{}
	resources := d.pageResources(page)
	fontDict := d.resolveDict(dictValue(resources, "/Font"))
	if fontDict == nil {
		return fonts
	}
	for _, name := range topLevelKeys(fontDict) {
		fonts[name] = d.loadFont(d.resolveDict(dictValue(fontDict, "/"+name)))
	}
	return fonts
}

func topLevelKeys(dict []byte) []string {
	dict = bytes.TrimSpace(dict)
	if !bytes.HasPrefix(dict, []byte("<<")) {
		return nil
	}
	var keys []string
	i := 2
	for i < len(dict) {
		i = skipSpace(dict, i)
		if i >= len(dict) || dict[i] == '>' {
			break
		}
		if dict[i] != '/' {
			i = skipValue(dict, i)
			continue
		}
		end := i + 1
		for end < len(dict) && !isDelimiter(dict[end]) && !isSpace(dict[end]) {
			end++
		}
		keys = append(keys, string(dict[i+1:end]))
		i = skipValue(dict, skipSpace(dict, end))
	}
	return keys
}

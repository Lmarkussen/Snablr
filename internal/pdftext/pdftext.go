// Package pdftext extracts the text of PDF documents so content rules,
// the credential harvester and the identity number check can read them.
//
// It is deliberately small: objects are found by scanning the file (no
// reliance on the cross-reference table, so damaged or truncated files still
// yield text), object streams are unpacked, and page content streams are
// interpreted for the text operators only. Fonts are mapped through their
// ToUnicode CMap or their simple encoding (WinAnsi, /Differences). Encrypted
// documents and scanned pages without a text layer yield no text.
package pdftext

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Limits bound the work done on one document.
type Limits struct {
	MaxStreamBytes int64 // decompressed size of one stream
	MaxTotalBytes  int64 // decompressed bytes over all streams
	MaxTextBytes   int   // extracted text
	MaxObjects     int
}

// DefaultLimits suit documents found on file shares.
var DefaultLimits = Limits{
	MaxStreamBytes: 16 << 20,
	MaxTotalBytes:  64 << 20,
	MaxTextBytes:   4 << 20,
	MaxObjects:     200000,
}

var (
	ErrNotPDF    = errors.New("not a PDF document")
	ErrEncrypted = errors.New("PDF document is encrypted")
	ErrNoText    = errors.New("PDF document has no extractable text")
)

// IsPDF reports whether data starts like a PDF document.
func IsPDF(data []byte) bool {
	head := data
	if len(head) > 1024 {
		head = head[:1024]
	}
	return bytes.Contains(head, []byte("%PDF-"))
}

// Extract returns the text of a PDF document, one line per text line.
func Extract(data []byte) (string, error) {
	return ExtractWithLimits(data, DefaultLimits)
}

type object struct {
	dict   []byte
	stream []byte // raw (still encoded) stream data
	body   []byte // object body for non-dictionary objects
}

type document struct {
	objects map[int]*object
	limits  Limits
	budget  int64
	decoded map[int][]byte
}

var objectHeader = regexp.MustCompile(`(?m)(?:^|[\s>\]])(\d{1,7})\s+(\d{1,5})\s+obj\b`)

func ExtractWithLimits(data []byte, limits Limits) (string, error) {
	if !IsPDF(data) {
		return "", ErrNotPDF
	}
	doc := &document{objects: map[int]*object{}, limits: limits, budget: limits.MaxTotalBytes, decoded: map[int][]byte{}}
	doc.scanObjects(data)
	if doc.encrypted(data) {
		return "", ErrEncrypted
	}
	doc.unpackObjectStreams()

	var out strings.Builder
	pages := doc.pages()
	for _, page := range pages {
		fonts := doc.pageFonts(page)
		for _, ref := range doc.contentRefs(page) {
			content, ok := doc.streamData(ref)
			if !ok {
				continue
			}
			interpret(content, fonts, &out, limits.MaxTextBytes)
			if out.Len() >= limits.MaxTextBytes {
				break
			}
		}
		out.WriteString("\n")
		if out.Len() >= limits.MaxTextBytes {
			break
		}
	}
	text := strings.TrimSpace(out.String())
	if text == "" {
		return "", ErrNoText
	}
	return text, nil
}

// scanObjects records every "N G obj ... endobj" in the file. A later
// definition of the same number (incremental update) wins.
func (d *document) scanObjects(data []byte) {
	locs := objectHeader.FindAllSubmatchIndex(data, -1)
	for index, loc := range locs {
		if len(d.objects) >= d.limits.MaxObjects {
			return
		}
		number, err := strconv.Atoi(string(data[loc[2]:loc[3]]))
		if err != nil {
			continue
		}
		start := loc[1]
		end := len(data)
		if index+1 < len(locs) {
			end = locs[index+1][0]
		}
		body := data[start:end]
		if stop := bytes.Index(body, []byte("endobj")); stop >= 0 {
			// A stream may itself contain "endobj"; only cut before the
			// stream keyword when there is no stream.
			if streamAt := bytes.Index(body, []byte("stream")); streamAt < 0 || stop < streamAt {
				body = body[:stop]
			}
		}
		d.objects[number] = parseObject(body)
	}
}

func parseObject(body []byte) *object {
	body = bytes.TrimLeft(body, " \t\r\n\f\x00")
	obj := &object{body: body}
	if !bytes.HasPrefix(body, []byte("<<")) {
		return obj
	}
	end := matchDict(body, 0)
	if end < 0 {
		obj.dict = body
		return obj
	}
	obj.dict = body[:end]
	rest := body[end:]
	trimmed := bytes.TrimLeft(rest, " \t\r\n\f")
	if !bytes.HasPrefix(trimmed, []byte("stream")) {
		return obj
	}
	streamStart := len(rest) - len(trimmed) + len("stream")
	if streamStart < len(rest) && rest[streamStart] == '\r' {
		streamStart++
	}
	if streamStart < len(rest) && rest[streamStart] == '\n' {
		streamStart++
	}
	raw := rest[streamStart:]
	if length, ok := directInt(obj.dict, "/Length"); ok && length >= 0 && length <= len(raw) {
		after := bytes.TrimLeft(raw[length:], " \t\r\n\f")
		if bytes.HasPrefix(after, []byte("endstream")) {
			obj.stream = raw[:length]
			return obj
		}
	}
	if stop := bytes.Index(raw, []byte("endstream")); stop >= 0 {
		raw = bytes.TrimRight(raw[:stop], "\r\n")
	}
	obj.stream = raw
	return obj
}

// matchDict returns the index just after the dictionary starting at start.
func matchDict(data []byte, start int) int {
	depth := 0
	for i := start; i < len(data); i++ {
		switch data[i] {
		case '(':
			i = skipLiteral(data, i)
		case '<':
			if i+1 < len(data) && data[i+1] == '<' {
				depth++
				i++
			} else {
				for i < len(data) && data[i] != '>' {
					i++
				}
			}
		case '>':
			if i+1 < len(data) && data[i+1] == '>' {
				depth--
				i++
				if depth == 0 {
					return i + 1
				}
			}
		case '%':
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				i++
			}
		}
	}
	return -1
}

func skipLiteral(data []byte, start int) int {
	depth := 0
	for i := start; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(data)
}

func (d *document) encrypted(data []byte) bool {
	tail := data
	if len(tail) > 1<<20 {
		tail = tail[len(tail)-1<<20:]
	}
	if bytes.Contains(tail, []byte("/Encrypt")) {
		return true
	}
	for _, obj := range d.objects {
		if bytes.Contains(obj.dict, []byte("/Type/XRef")) || bytes.Contains(obj.dict, []byte("/Type /XRef")) {
			if bytes.Contains(obj.dict, []byte("/Encrypt")) {
				return true
			}
		}
	}
	return false
}

// unpackObjectStreams adds the objects compressed inside /Type /ObjStm.
func (d *document) unpackObjectStreams() {
	var streams []int
	for number, obj := range d.objects {
		if hasName(obj.dict, "/Type", "ObjStm") {
			streams = append(streams, number)
		}
	}
	for _, number := range streams {
		obj := d.objects[number]
		count, ok1 := directInt(obj.dict, "/N")
		first, ok2 := directInt(obj.dict, "/First")
		if !ok1 || !ok2 {
			continue
		}
		data, ok := d.streamData(number)
		if !ok || first > len(data) {
			continue
		}
		header := strings.Fields(string(data[:first]))
		type entry struct{ number, offset int }
		var entries []entry
		for i := 0; i+1 < len(header) && len(entries) < count; i += 2 {
			n, err1 := strconv.Atoi(header[i])
			off, err2 := strconv.Atoi(header[i+1])
			if err1 != nil || err2 != nil {
				break
			}
			entries = append(entries, entry{n, off})
		}
		for i, e := range entries {
			start := first + e.offset
			end := len(data)
			if i+1 < len(entries) {
				end = first + entries[i+1].offset
			}
			if start < 0 || start > end || end > len(data) {
				continue
			}
			if _, exists := d.objects[e.number]; exists {
				continue
			}
			if len(d.objects) >= d.limits.MaxObjects {
				return
			}
			d.objects[e.number] = parseObject(data[start:end])
		}
	}
}

// streamData returns the decoded data of a stream object.
func (d *document) streamData(number int) ([]byte, bool) {
	if data, ok := d.decoded[number]; ok {
		return data, data != nil
	}
	obj := d.objects[number]
	if obj == nil || obj.stream == nil {
		d.decoded[number] = nil
		return nil, false
	}
	data, ok := d.decode(obj)
	if !ok {
		d.decoded[number] = nil
		return nil, false
	}
	d.decoded[number] = data
	return data, true
}

var filterName = regexp.MustCompile(`/([A-Za-z0-9]+)`)

func (d *document) decode(obj *object) ([]byte, bool) {
	data := obj.stream
	filters := d.filters(obj.dict)
	for _, filter := range filters {
		var err error
		switch filter {
		case "FlateDecode", "Fl":
			data, err = d.inflate(data)
		case "ASCIIHexDecode", "AHx":
			data, err = asciiHex(data)
		case "ASCII85Decode", "A85":
			data, err = ascii85Decode(data)
		default:
			return nil, false // images and other encodings carry no text
		}
		if err != nil && len(data) == 0 {
			return nil, false
		}
	}
	if predictor, ok := d.predictor(obj.dict); ok && predictor >= 10 {
		columns, _ := directInt(obj.dict, "/Columns")
		data = undoPNGPredictor(data, columns)
	}
	return data, true
}

func (d *document) filters(dict []byte) []string {
	index := bytes.Index(dict, []byte("/Filter"))
	if index < 0 {
		return nil
	}
	rest := bytes.TrimLeft(dict[index+len("/Filter"):], " \t\r\n")
	if bytes.HasPrefix(rest, []byte("[")) {
		end := bytes.IndexByte(rest, ']')
		if end < 0 {
			return nil
		}
		var out []string
		for _, m := range filterName.FindAllSubmatch(rest[:end], -1) {
			out = append(out, string(m[1]))
		}
		return out
	}
	if m := filterName.FindSubmatch(rest); m != nil && bytes.HasPrefix(rest, []byte("/")) {
		return []string{string(m[1])}
	}
	return nil
}

func (d *document) predictor(dict []byte) (int, bool) {
	return directInt(dict, "/Predictor")
}

func (d *document) inflate(data []byte) ([]byte, error) {
	limit := d.limits.MaxStreamBytes
	if d.budget < limit {
		limit = d.budget
	}
	if limit <= 0 {
		return nil, errors.New("decompression budget exhausted")
	}
	var reader io.Reader
	if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
		reader = zr
	} else {
		reader = flate.NewReader(bytes.NewReader(data))
	}
	out, err := io.ReadAll(io.LimitReader(reader, limit))
	d.budget -= int64(len(out))
	// Truncated or slightly damaged streams still yield their leading text.
	return out, err
}

func asciiHex(data []byte) ([]byte, error) {
	clean := make([]byte, 0, len(data))
	for _, c := range data {
		if c == '>' {
			break
		}
		if isHex(c) {
			clean = append(clean, c)
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	out := make([]byte, len(clean)/2)
	_, err := hex.Decode(out, clean)
	return out, err
}

func ascii85Decode(data []byte) ([]byte, error) {
	data = bytes.TrimSpace(data)
	data = bytes.TrimPrefix(data, []byte("<~"))
	if end := bytes.Index(data, []byte("~>")); end >= 0 {
		data = data[:end]
	}
	out := make([]byte, len(data))
	n, _, err := ascii85.Decode(out, data, true)
	return out[:n], err
}

func undoPNGPredictor(data []byte, columns int) []byte {
	if columns <= 0 {
		return data
	}
	row := columns + 1
	if len(data)%row != 0 {
		return data
	}
	out := make([]byte, 0, len(data)/row*columns)
	previous := make([]byte, columns)
	for start := 0; start+row <= len(data); start += row {
		kind := data[start]
		current := append([]byte{}, data[start+1:start+row]...)
		for i := range current {
			left := byte(0)
			if i > 0 {
				left = current[i-1]
			}
			switch kind {
			case 1:
				current[i] += left
			case 2:
				current[i] += previous[i]
			case 3:
				current[i] += byte((int(left) + int(previous[i])) / 2)
			case 4:
				upLeft := byte(0)
				if i > 0 {
					upLeft = previous[i-1]
				}
				current[i] += paeth(left, previous[i], upLeft)
			}
		}
		out = append(out, current...)
		previous = current
	}
	return out
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	default:
		return c
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

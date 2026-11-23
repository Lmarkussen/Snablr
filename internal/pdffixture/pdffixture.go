// Package pdffixture builds small synthetic PDF documents for tests.
package pdffixture

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

// Options select how the document is written.
type Options struct {
	Compress      bool   // FlateDecode content streams
	ObjectStreams bool   // put font and page dictionaries in an object stream
	Encrypted     bool   // add an /Encrypt entry to the trailer
	FontDict      string // overrides the font dictionary (without the ToUnicode entry)
	ToUnicode     string // a ToUnicode CMap; added to the font when set
}

// Simple writes one page whose content stream is content, using font /F1.
func Simple(content string, opts Options) []byte {
	return Pages([]string{content}, opts)
}

// Pages writes one page per content stream.
func Pages(contents []string, opts Options) []byte {
	type obj struct {
		number int
		body   string
		stream []byte
	}
	var objects []obj
	next := 1
	add := func(body string, stream []byte) int {
		objects = append(objects, obj{next, body, stream})
		next++
		return next - 1
	}
	fontDict := opts.FontDict
	if fontDict == "" {
		fontDict = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
	}
	if opts.ToUnicode != "" {
		cmap := add("", []byte(opts.ToUnicode))
		fontDict = strings.TrimSuffix(strings.TrimSpace(fontDict), ">>") + fmt.Sprintf(" /ToUnicode %d 0 R >>", cmap)
	}
	var contentRefs []int
	for _, content := range contents {
		data := []byte(content)
		dict := ""
		if opts.Compress {
			var buf bytes.Buffer
			w := zlib.NewWriter(&buf)
			_, _ = w.Write(data)
			_ = w.Close()
			data = buf.Bytes()
			dict = " /Filter /FlateDecode"
		}
		contentRefs = append(contentRefs, add(dict, data))
	}
	// Dictionaries that may go into an object stream.
	fontNumber := next
	pagesNumber := next + 1
	firstPage := next + 2
	catalogNumber := firstPage + len(contents)
	dicts := map[int]string{fontNumber: fontDict}
	var kids []string
	for i, ref := range contentRefs {
		page := firstPage + i
		kids = append(kids, fmt.Sprintf("%d 0 R", page))
		dicts[page] = fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] /Contents %d 0 R >>", pagesNumber, ref)
	}
	dicts[pagesNumber] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 %d 0 R >> >> >>", strings.Join(kids, " "), len(contents), fontNumber)
	dicts[catalogNumber] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesNumber)
	next = catalogNumber + 1

	var out bytes.Buffer
	out.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	write := func(number int, body string, stream []byte) {
		fmt.Fprintf(&out, "%d 0 obj\n", number)
		if stream != nil {
			fmt.Fprintf(&out, "<< /Length %d%s >>\nstream\n", len(stream), body)
			out.Write(stream)
			out.WriteString("\nendstream\n")
		} else {
			out.WriteString(body + "\n")
		}
		out.WriteString("endobj\n")
	}
	for _, o := range objects {
		write(o.number, o.body, o.stream)
	}
	if opts.ObjectStreams {
		var header, body strings.Builder
		for number := fontNumber; number <= catalogNumber; number++ {
			fmt.Fprintf(&header, "%d %d ", number, body.Len())
			body.WriteString(dicts[number] + "\n")
		}
		data := []byte(header.String() + body.String())
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write(data)
		_ = w.Close()
		write(next, fmt.Sprintf(" /Type /ObjStm /N %d /First %d /Filter /FlateDecode", catalogNumber-fontNumber+1, header.Len()), buf.Bytes())
	} else {
		for number := fontNumber; number <= catalogNumber; number++ {
			write(number, dicts[number], nil)
		}
	}
	encrypt := ""
	if opts.Encrypted {
		encrypt = " /Encrypt << /Filter /Standard /V 2 /R 3 /Length 128 /P -4 >>"
	}
	fmt.Fprintf(&out, "trailer\n<< /Root %d 0 R%s >>\n%%%%EOF\n", catalogNumber, encrypt)
	return out.Bytes()
}

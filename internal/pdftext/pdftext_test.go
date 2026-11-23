package pdftext

import (
	"errors"
	"strings"
	"testing"

	"snablr/internal/pdffixture"
)

func extract(t *testing.T, data []byte) string {
	t.Helper()
	text, err := Extract(data)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	return text
}

func TestExtractSimpleFontsAndLines(t *testing.T) {
	content := "BT /F1 12 Tf 72 700 Td (Passord: Vinter2025!) Tj 0 -14 Td (F\\370dselsnummer og \\(parentes\\)) Tj T* [(Tilgangs)-20(kode)-300(her)] TJ ET"
	for _, compress := range []bool{false, true} {
		text := extract(t, pdffixture.Simple(content, pdffixture.Options{Compress: compress}))
		for _, want := range []string{"Passord: Vinter2025!\n", "Fødselsnummer og (parentes)\n", "Tilgangskode her"} {
			if !strings.Contains(text+"\n", want) {
				t.Errorf("compress=%v: missing %q in %q", compress, want, text)
			}
		}
	}
}

func TestExtractToUnicodeTwoByteFont(t *testing.T) {
	// Codes 0x0001.. map to "Barnevern ø" through bfchar and bfrange.
	cmap := `/CIDInit /ProcSet findresource begin
begincmap
1 begincodespacerange <0000> <FFFF> endcodespacerange
2 beginbfchar
<0001> <0042>
<0002> <00F8>
endbfchar
1 beginbfrange
<0003> <001C> <0061>
endbfrange
endcmap`
	// "Barnevern ø": B a r n e v e r n space(0x001D unmapped->skip) ø
	code := func(r rune) string { return fmtCode(uint16(r-'a') + 3) }
	hexText := "0001" + code('a') + code('r') + code('n') + code('e') + code('v') + code('e') + code('r') + code('n') + "0002"
	content := "BT /F1 12 Tf 72 700 Td <" + hexText + "> Tj ET"
	font := "<< /Type /Font /Subtype /Type0 /BaseFont /Arial /Encoding /Identity-H >>"
	for _, objectStreams := range []bool{false, true} {
		text := extract(t, pdffixture.Simple(content, pdffixture.Options{Compress: true, ObjectStreams: objectStreams, FontDict: font, ToUnicode: cmap}))
		if text != "Barnevernø" {
			t.Errorf("objectStreams=%v: got %q", objectStreams, text)
		}
	}
}

func fmtCode(v uint16) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[v>>12&15], digits[v>>8&15], digits[v>>4&15], digits[v&15]})
}

func TestExtractDifferencesEncoding(t *testing.T) {
	font := "<< /Type /Font /Subtype /Type1 /BaseFont /Custom /Encoding << /Type /Encoding /Differences [ 1 /oslash /aring /AE ] >> >>"
	content := "BT /F1 12 Tf (\\001\\002\\003 ok) Tj ET"
	if text := extract(t, pdffixture.Simple(content, pdffixture.Options{FontDict: font})); text != "øåÆ ok" {
		t.Fatalf("got %q", text)
	}
}

func TestExtractPagesInOrder(t *testing.T) {
	data := pdffixture.Pages([]string{"BT /F1 12 Tf (side en) Tj ET", "BT /F1 12 Tf (side to) Tj ET"}, pdffixture.Options{Compress: true})
	if text := extract(t, data); text != "side en\n\nside to" {
		t.Fatalf("got %q", text)
	}
}

func TestExtractRefusesEncryptedAndImageOnly(t *testing.T) {
	if _, err := Extract(pdffixture.Simple("BT /F1 12 Tf (hemmelig) Tj ET", pdffixture.Options{Encrypted: true})); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("encrypted: got %v", err)
	}
	if _, err := Extract(pdffixture.Simple("q 100 0 0 100 0 0 cm /Im1 Do Q", pdffixture.Options{})); !errors.Is(err, ErrNoText) {
		t.Fatalf("image only: got %v", err)
	}
	if _, err := Extract([]byte("just text")); !errors.Is(err, ErrNotPDF) {
		t.Fatalf("not a pdf: got %v", err)
	}
}

func TestExtractSurvivesTruncationAndGarbage(t *testing.T) {
	data := pdffixture.Pages([]string{"BT /F1 12 Tf (forste side) Tj ET", "BT /F1 12 Tf (andre side) Tj ET"}, pdffixture.Options{})
	// Cut the file before its trailer: objects are found without the xref.
	cut := data[:strings.Index(string(data), "trailer")]
	if text, err := Extract(cut); err != nil || !strings.Contains(text, "forste side") {
		t.Fatalf("truncated: %q %v", text, err)
	}
	garbage := append([]byte("%PDF-1.4\n"), []byte(strings.Repeat("1 0 obj << /Length 999999 >> stream \x00\xff endobj ", 2000))...)
	if _, err := Extract(garbage); err == nil {
		t.Fatal("garbage must not yield text")
	}
}

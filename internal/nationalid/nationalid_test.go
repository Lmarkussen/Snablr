package nationalid

import (
	"fmt"
	"strings"
	"testing"
)

// makeNumber builds a number with correct control digits from its parts, so
// no identity number is written in the source. It returns "" when the parts
// cannot form a valid number (a control digit would be 10).
func makeNumber(day, month, year, individual int) string {
	base := fmt.Sprintf("%02d%02d%02d%03d", day, month, year%100, individual)
	var d [11]int
	for i := 0; i < 9; i++ {
		d[i] = int(base[i] - '0')
	}
	sum := 0
	for i, w := range weights1 {
		sum += d[i] * w
	}
	k1 := (11 - sum%11) % 11
	if k1 == 10 {
		return ""
	}
	d[9] = k1
	sum = 0
	for i, w := range weights2 {
		sum += d[i] * w
	}
	k2 := (11 - sum%11) % 11
	if k2 == 10 {
		return ""
	}
	return fmt.Sprintf("%s%d%d", base, k1, k2)
}

// validNumbers returns n valid numbers with the given day/month offsets.
func validNumbers(n, dayOffset, monthOffset int) []string {
	var out []string
	for individual := 500; len(out) < n; individual++ {
		day := 1 + individual%28
		month := 1 + individual%12
		if number := makeNumber(day+dayOffset, month+monthOffset, 70+individual%30, individual); number != "" {
			out = append(out, number)
		}
	}
	return out
}

func TestClassify(t *testing.T) {
	cases := []struct {
		number string
		kind   Kind
	}{
		{validNumbers(1, 0, 0)[0], Fodselsnummer},
		{validNumbers(1, 40, 0)[0], DNummer},
		{validNumbers(1, 0, 40)[0], HNummer},
		{validNumbers(1, 0, 80)[0], Synthetic},
	}
	for _, c := range cases {
		kind, ok := Classify(c.number)
		if !ok || kind != c.kind {
			t.Errorf("Classify(%s) = %q %v, want %q", c.number, kind, ok, c.kind)
		}
	}
	good := validNumbers(1, 0, 0)[0]
	broken := good[:10] + string('0'+(good[10]-'0'+1)%10)
	for _, number := range []string{broken, "00000000000", "11111111111", "31029912345", "3202991234", "abcdefghijk"} {
		if _, ok := Classify(number); ok {
			t.Errorf("Classify(%s) accepted an invalid number", number)
		}
	}
}

func TestFindLabelsAndFormats(t *testing.T) {
	numbers := validNumbers(4, 0, 0)
	text := strings.Join([]string{
		"Fødselsnummer: " + numbers[0],
		"Pasient " + numbers[1][:6] + " " + numbers[1][6:],
		"fnr",
		numbers[2],
		"Ordrenummer 1" + numbers[3] + " og beløp 12.500,00",
	}, "\n")
	result := Find(text)
	got := map[string]bool{}
	for _, m := range result.Matches {
		got[m.Number] = m.Labelled
	}
	if labelled, ok := got[numbers[0]]; !ok || !labelled {
		t.Errorf("labelled number missing: %v", got)
	}
	if labelled, ok := got[numbers[1]]; !ok || labelled {
		t.Errorf("spaced number must be found, unlabelled: %v", got)
	}
	if labelled, ok := got[numbers[2]]; !ok || !labelled {
		t.Errorf("label on the previous line must count: %v", got)
	}
	if _, ok := got[numbers[3]]; ok {
		t.Errorf("a number inside a longer number must not match: %v", got)
	}
}

func TestFindHeaderLabelsWholeTable(t *testing.T) {
	numbers := validNumbers(3, 0, 0)
	text := "Navn;Fødselsnummer;Klasse\nA;" + numbers[0] + ";1A\nB;" + numbers[1] + ";1B\nC;" + numbers[2] + ";1C\n"
	result := Find(text)
	if len(result.Matches) != 3 {
		t.Fatalf("want 3 matches, got %+v", result.Matches)
	}
	for _, m := range result.Matches {
		if !m.Labelled {
			t.Fatalf("header must label every row: %+v", m)
		}
	}
}

// Account, phone and order numbers are 11 digits too; almost none of them
// pass both control digits and the date check.
func TestFindRejectsMostRandomNumbers(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "%011d\n", (int64(i)*7919+12345)*104729%100000000000)
	}
	result := Find(b.String())
	if result.Candidates != 20000 {
		t.Fatalf("candidates = %d", result.Candidates)
	}
	if share := float64(len(result.Matches)) / float64(result.Candidates); share > 0.01 {
		t.Fatalf("too many random numbers accepted: %d of %d", len(result.Matches), result.Candidates)
	}
}

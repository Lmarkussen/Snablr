package state

import "testing"

func TestNormalizeShareKeepsSharePointRootSite(t *testing.T) {
	cases := map[string]string{"/": "/", "/sites/HR": "sites/hr", `\\Finance\\`: "finance", "C$": "c$", "": "", "  ": ""}
	for in, want := range cases {
		if got := NormalizeShare(in); got != want {
			t.Errorf("NormalizeShare(%q) = %q, want %q", in, got, want)
		}
	}
}

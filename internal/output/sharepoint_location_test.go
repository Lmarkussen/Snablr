package output

import (
	"testing"

	"snablr/internal/scanner"
)

func TestSharePointFindingsShowURLs(t *testing.T) {
	f := scanner.Finding{Host: "http://intranet", Share: "/sites/hr", FilePath: "Shared Documents/lønn.txt"}
	if got := uncPath(f); got != "http://intranet/sites/hr/Shared Documents/lønn.txt" {
		t.Fatalf("uncPath = %q", got)
	}
	if got := findingDisplayPath(f); got != "http://intranet/sites/hr/Shared Documents/lønn.txt" {
		t.Fatalf("findingDisplayPath = %q", got)
	}
	if got := downloadHref(f); got != "http://intranet/sites/hr/Shared%20Documents/l%C3%B8nn.txt" {
		t.Fatalf("downloadHref = %q", got)
	}
	if got := liveLocation("http://intranet", "/", "Felles/Rutiner"); got != "http://intranet/Felles/Rutiner" {
		t.Fatalf("liveLocation = %q", got)
	}
	smbFinding := scanner.Finding{Host: "files01", Share: "Felles", FilePath: "IT/a.txt"}
	if got := uncPath(smbFinding); got != `\\files01\Felles\IT\a.txt` {
		t.Fatalf("SMB uncPath changed: %q", got)
	}
	if got := liveLocation("files01", "Felles", ""); got != `\\files01\Felles` {
		t.Fatalf("SMB liveLocation changed: %q", got)
	}
}

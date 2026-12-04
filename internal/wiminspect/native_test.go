package wiminspect

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snablr/internal/artifact"
)

func nativeFixture(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "wimfile", "testdata", name+".wim.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func nativeOptions() Options {
	return Options{Enabled: true, DeploymentImages: true, MaxDeploymentReadBytes: 8 << 20}
}

func memberContent(result Result, suffix string) (string, bool) {
	for _, member := range result.Members {
		if strings.HasSuffix(strings.ToLower(member.Path), strings.ToLower(suffix)) && member.ContentRead {
			return string(member.Content), true
		}
	}
	return "", false
}

func TestInspectReaderAtFindsDeploymentFilesWithoutWimlib(t *testing.T) {
	for _, name := range []string{"lzx", "xpress", "none"} {
		data := nativeFixture(t, name)
		result, err := InspectReaderAt(context.Background(), bytes.NewReader(data), int64(len(data)), nativeOptions(), artifact.Origin{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer func() {
			for _, binary := range result.BinaryMembers {
				_ = binary.Artifact.Close()
			}
		}()
		bootstrap, ok := memberContent(result, "Deploy/Control/Bootstrap.ini")
		if !ok || !strings.Contains(bootstrap, "UserPassword=Fixture-Bootstrap-01!") {
			t.Fatalf("%s: Bootstrap.ini not read: %#v", name, result.Members)
		}
		if _, ok := memberContent(result, "Windows/Panther/unattend.xml"); !ok {
			t.Fatalf("%s: unattend.xml not read", name)
		}
		if len(result.BinaryMembers) != 1 || !strings.EqualFold(result.BinaryMembers[0].Path, "Windows/System32/config/SAM") {
			t.Fatalf("%s: SAM hive not extracted: %#v", name, result.BinaryMembers)
		}
	}
}

func TestInspectReaderAtTextOnlySkipsHives(t *testing.T) {
	data := nativeFixture(t, "lzx")
	opts := nativeOptions()
	opts.DeploymentTextOnly = true
	result, err := InspectReaderAt(context.Background(), bytes.NewReader(data), int64(len(data)), opts, artifact.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.BinaryMembers) != 0 {
		t.Fatalf("text-only read extracted binaries: %#v", result.BinaryMembers)
	}
	if _, ok := memberContent(result, "Deploy/Control/Bootstrap.ini"); !ok {
		t.Fatal("Bootstrap.ini not read")
	}
}

func TestInspectReaderAtStopsAtReadBudget(t *testing.T) {
	data := nativeFixture(t, "none")
	opts := nativeOptions()
	opts.MaxDeploymentReadBytes = 4096
	_, err := InspectReaderAt(context.Background(), bytes.NewReader(data), int64(len(data)), opts, artifact.Origin{})
	if !errors.Is(err, ErrReadBudget) {
		t.Fatalf("expected ErrReadBudget, got %v", err)
	}
}

func TestInspectReaderAtRejectsNonWIM(t *testing.T) {
	junk := bytes.Repeat([]byte("junk"), 1024)
	if _, err := InspectReaderAt(context.Background(), bytes.NewReader(junk), int64(len(junk)), nativeOptions(), artifact.Origin{}); err == nil {
		t.Fatal("junk accepted as a WIM")
	}
}

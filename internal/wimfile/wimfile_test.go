package wimfile

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The fixtures are made by testdata/mkfixtures.py with wimlib-imagex: one
// tree captured uncompressed, with XPRESS, with LZX and with LZX in 64 KiB
// chunks, each with a second image appended.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name+".wim.gz"))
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

var fixtureFiles = []string{
	"/Bin/calls.bin",
	"/Deep/a/b/c/d/e/f.txt",
	"/Deploy/Control/Bootstrap.ini",
	"/Docs/big.txt",
	"/Docs/empty.txt",
	"/Docs/random.bin",
	"/Unicode/Æøå-fil.txt",
	"/Windows/Panther/unattend.xml",
	"/Windows/System32/config/SAM",
}

func TestReadsEveryFileOfEveryCompressionType(t *testing.T) {
	for _, name := range []string{"none", "xpress", "lzx", "lzx64k"} {
		t.Run(name, func(t *testing.T) {
			data := loadFixture(t, name)
			w, err := Open(bytes.NewReader(data), int64(len(data)), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if w.ImageCount() != 2 {
				t.Fatalf("images = %d, want 2", w.ImageCount())
			}
			files, err := w.Files(1)
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, file := range files {
				paths = append(paths, file.Path)
				// ReadFile checks every byte against the stored SHA-1.
				content, err := w.ReadFile(file, 0)
				if err != nil {
					t.Fatalf("%s: %v", file.Path, err)
				}
				if int64(len(content)) != file.Size {
					t.Fatalf("%s: read %d bytes, size %d", file.Path, len(content), file.Size)
				}
			}
			sort.Strings(paths)
			if strings.Join(paths, "\n") != strings.Join(fixtureFiles, "\n") {
				t.Fatalf("files:\n%s", strings.Join(paths, "\n"))
			}
			bootstrap := fileByPath(t, files, "/Deploy/Control/Bootstrap.ini")
			content, _ := w.ReadFile(bootstrap, 0)
			if !bytes.Contains(content, []byte("UserPassword=Fixture-Bootstrap-01!")) {
				t.Fatalf("Bootstrap.ini content: %q", content)
			}

			second, err := w.Files(2)
			if err != nil || len(second) != 1 || second[0].Path != "/Image2/second.txt" {
				t.Fatalf("second image: %v %#v", err, second)
			}
		})
	}
}

func TestReadFileRespectsLimit(t *testing.T) {
	data := loadFixture(t, "lzx")
	w, err := Open(bytes.NewReader(data), int64(len(data)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	files, err := w.Files(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.ReadFile(fileByPath(t, files, "/Docs/big.txt"), 1024); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

// countingReader records how many bytes were read, to show that a file is
// found without reading the whole image.
type countingReader struct {
	r     io.ReaderAt
	bytes int64
}

func (c *countingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.bytes += int64(n)
	return n, err
}

func TestReadsOnlyWhatItNeeds(t *testing.T) {
	data := loadFixture(t, "none")
	counter := &countingReader{r: bytes.NewReader(data)}
	w, err := Open(counter, int64(len(data)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	files, err := w.Files(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.ReadFile(fileByPath(t, files, "/Deploy/Control/Bootstrap.ini"), 0); err != nil {
		t.Fatal(err)
	}
	if counter.bytes*10 > int64(len(data)) {
		t.Fatalf("read %d of %d bytes to find one small file", counter.bytes, len(data))
	}
}

func TestCorruptDataIsRejected(t *testing.T) {
	data := loadFixture(t, "lzx")
	w, err := Open(bytes.NewReader(data), int64(len(data)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	files, err := w.Files(1)
	if err != nil {
		t.Fatal(err)
	}
	big := fileByPath(t, files, "/Docs/big.txt")
	res := w.streams[big.hash]
	damaged := append([]byte(nil), data...)
	for i := res.offset + res.sizeInWIM/2; i < res.offset+res.sizeInWIM/2+16; i++ {
		damaged[i] ^= 0x5a
	}
	w2, err := Open(bytes.NewReader(damaged), int64(len(damaged)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.ReadFile(big, 0); err == nil {
		t.Fatal("damaged resource was accepted")
	}
}

func TestNotAWIM(t *testing.T) {
	junk := bytes.Repeat([]byte("not a wim "), 64)
	if _, err := Open(bytes.NewReader(junk), int64(len(junk)), Options{}); !errors.Is(err, ErrNotWIM) {
		t.Fatalf("expected ErrNotWIM, got %v", err)
	}
}

func fileByPath(t *testing.T, files []File, p string) File {
	t.Helper()
	for _, file := range files {
		if file.Path == p {
			return file
		}
	}
	t.Fatalf("no file %s", p)
	return File{}
}

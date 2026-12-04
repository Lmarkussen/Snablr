package keyinspect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

// syntheticBinary imitates a program file: a PE header, NUL padding and
// line breaks, so the key sits far from the start of the file.
func syntheticBinary(size int) []byte {
	var b bytes.Buffer
	b.WriteString("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")
	b.WriteString("This program cannot be run in DOS mode.\r\r\n$\x00\x00\x00PE\x00\x00d\x86")
	for b.Len() < size {
		b.Write([]byte{0x00, 0x01, 0xfe, '\n', 0x00, 0x8b, 0xc3})
	}
	return b.Bytes()
}

func TestInspectorContextShowsKeyEmbeddedInBinary(t *testing.T) {
	t.Parallel()

	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	content := append(append(syntheticBinary(4096), key...), syntheticBinary(512)...)

	match := New().InspectContent(Candidate{Name: "tool.exe", Extension: ".exe"}, content)
	if len(match) != 1 {
		t.Fatalf("embedded key was not found: %#v", match)
	}
	context := match[0].Context
	if !strings.HasPrefix(context, "-----BEGIN RSA PRIVATE KEY-----") {
		t.Fatalf("context does not start at the key: %q", context)
	}
	// Look for the header text, not "MZ" alone: a random key's base64 body
	// contains "MZ" in about one run of six.
	if strings.Contains(context, "DOS mode") || strings.ContainsRune(context, 0) {
		t.Fatalf("context shows the program header instead of the key: %q", context)
	}
}

func TestInspectorContextEndsAtKeyEndLine(t *testing.T) {
	t.Parallel()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	content := append(append(syntheticBinary(2048), key...), syntheticBinary(512)...)

	match := New().InspectContent(Candidate{Name: "tool.dll", Extension: ".dll"}, content)
	if len(match) != 1 {
		t.Fatalf("embedded key was not found: %#v", match)
	}
	if want := strings.TrimSpace(string(key)); match[0].Context != want {
		t.Fatalf("context should be exactly the key\nwant %q\ngot  %q", want, match[0].Context)
	}
}

func TestInspectorContextOfPlainKeyFileIsUnchanged(t *testing.T) {
	t.Parallel()

	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	match := New().InspectContent(Candidate{Name: "id_rsa"}, key)
	if len(match) != 1 || match[0].Context != limitText(string(key), 320) {
		t.Fatalf("plain key file context changed: %#v", match)
	}
}

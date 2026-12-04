package sharepoint

import (
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"

	"snablr/internal/smb"
)

func utf16le(s string) []byte {
	var out []byte
	for _, r := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// challengeMessage builds an NTLM CHALLENGE (type 2) for domain CORP.
func challengeMessage() []byte {
	target := utf16le("CORP")
	var info []byte
	info = binary.LittleEndian.AppendUint16(info, 2) // MsvAvNbDomainName
	info = binary.LittleEndian.AppendUint16(info, uint16(len(target)))
	info = append(info, target...)
	info = append(info, 0, 0, 0, 0) // MsvAvEOL
	msg := make([]byte, 56)
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 2)
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(target)))
	binary.LittleEndian.PutUint16(msg[14:], uint16(len(target)))
	binary.LittleEndian.PutUint32(msg[16:], 56)
	flags := uint32(0x1 | 0x4 | 0x200 | 0x8000 | 0x80000 | 0x800000 | 0x2000000 | 0x20000000)
	binary.LittleEndian.PutUint32(msg[20:], flags)
	copy(msg[24:32], "chall\x00\x00\x01")
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(56+len(target)))
	msg = append(msg, target...)
	return append(msg, info...)
}

type ntlmServer struct {
	users []string
}

func (s *ntlmServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	token, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "NTLM "))
	if err != nil || len(token) < 12 || string(token[:8]) != "NTLMSSP\x00" {
		http.Error(w, "bad token", http.StatusBadRequest)
		return
	}
	switch binary.LittleEndian.Uint32(token[8:]) {
	case 1:
		w.Header().Set("WWW-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(challengeMessage()))
		w.WriteHeader(http.StatusUnauthorized)
	case 3:
		field := func(at int) string {
			n, off := binary.LittleEndian.Uint16(token[at:]), binary.LittleEndian.Uint32(token[at+4:])
			return decodeUTF16(token[off : off+uint32(n)])
		}
		s.users = append(s.users, field(28)+`\`+field(36))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ServerRelativeUrl":"/"}`))
	default:
		http.Error(w, "unexpected message", http.StatusBadRequest)
	}
}

func TestNTLMTransportCompletesHandshake(t *testing.T) {
	for _, auth := range []smb.Auth{
		smb.NewPasswordAuth(`CORP\alice`, "", "Secret1!"),
		func() smb.Auth {
			a, _ := smb.NewNTHashAuth("alice", "CORP", "8846f7eaee8fb117ad06bdd830b7586c")
			return a
		}(),
	} {
		server := &ntlmServer{}
		srv := httptest.NewServer(server)
		c := NewClient(Options{Sites: []string{srv.URL + "/"}})
		if err := c.ConnectWithAuth(srv.URL, auth); err != nil {
			t.Fatalf("%s: connect: %v", auth.Mode, err)
		}
		if len(server.users) != 1 || !strings.EqualFold(server.users[0], `CORP\alice`) {
			t.Fatalf("%s: server saw users %v", auth.Mode, server.users)
		}
		srv.Close()
	}
}

func TestOfferedScheme(t *testing.T) {
	h := http.Header{}
	if offeredScheme(h) != "" {
		t.Fatal("scheme offered without header")
	}
	h.Add("WWW-Authenticate", `Basic realm="x"`)
	h.Add("WWW-Authenticate", "Negotiate")
	if offeredScheme(h) != "Negotiate" {
		t.Fatal("Negotiate not used")
	}
	h.Add("WWW-Authenticate", "NTLM")
	if offeredScheme(h) != "NTLM" {
		t.Fatal("NTLM not preferred")
	}
}

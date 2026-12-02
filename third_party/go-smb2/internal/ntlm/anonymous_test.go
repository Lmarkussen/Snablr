package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"testing"
)

func TestAnonymousAuthenticateMessage(t *testing.T) {
	c := &Client{Workstation: "WS01"}
	if !c.Anonymous() {
		t.Fatal("client without credentials is not anonymous")
	}
	s := NewServer("server")

	nmsg, err := c.Negotiate()
	if err != nil {
		t.Fatal(err)
	}
	cmsg, err := s.Challenge(nmsg)
	if err != nil {
		t.Fatal(err)
	}
	amsg, err := c.Authenticate(cmsg)
	if err != nil {
		t.Fatal(err)
	}

	if got := le.Uint16(amsg[12:14]); got != 0 {
		t.Fatalf("LmChallengeResponseLen = %d, want 0", got)
	}
	if got := le.Uint16(amsg[20:22]); got != 0 {
		t.Fatalf("NtChallengeResponseLen = %d, want 0", got)
	}
	if got := le.Uint16(amsg[28:30]); got != 0 {
		t.Fatalf("DomainNameLen = %d, want 0 (target name must not be sent)", got)
	}
	if got := le.Uint16(amsg[36:38]); got != 0 {
		t.Fatalf("UserNameLen = %d, want 0", got)
	}
	for _, field := range []int{16, 24, 32, 40, 56} {
		if o := le.Uint32(amsg[field : field+4]); o < 88 || int(o) > len(amsg) {
			t.Fatalf("field at %d has offset %d outside the payload", field, o)
		}
	}
	flags := le.Uint32(amsg[60:64])
	if flags&NTLMSSP_NEGOTIATE_KEY_EXCH == 0 || le.Uint16(amsg[52:54]) != 16 {
		t.Fatal("anonymous message does not carry the exchanged session key")
	}
	sess := c.Session()
	if sess == nil {
		t.Fatal("anonymous authentication has no session for the SPNEGO MIC")
	}
	// The session key is exchanged under the anonymous SessionBaseKey Z(16).
	keyOff := le.Uint32(amsg[56:60])
	cipher, _ := rc4.NewCipher(make([]byte, 16))
	exported := make([]byte, 16)
	cipher.XORKeyStream(exported, amsg[keyOff:keyOff+16])
	if !bytes.Equal(exported, sess.SessionKey()) {
		t.Fatal("encrypted session key is not keyed by Z(16)")
	}
	mic := append([]byte(nil), amsg[72:88]...)
	zeroed := append([]byte(nil), amsg...)
	copy(zeroed[72:88], make([]byte, 16))
	h := hmac.New(md5.New, exported)
	h.Write(nmsg)
	h.Write(cmsg)
	h.Write(zeroed)
	if !bytes.Equal(h.Sum(nil), mic) {
		t.Fatal("MIC does not cover the negotiate, challenge and authenticate messages")
	}
}

func TestPasswordClientIsNotAnonymous(t *testing.T) {
	for _, c := range []*Client{{User: "guest"}, {Password: "x"}, {Hash: make([]byte, 16)}} {
		if c.Anonymous() {
			t.Fatalf("%+v reported as anonymous", c)
		}
	}
}

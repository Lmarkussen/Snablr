package smb2

import (
	"encoding/binary"
	"testing"

	. "github.com/hirochachacha/go-smb2/internal/erref"
	. "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestNTLMInitiatorAnonymousHasNoKeyOrMIC(t *testing.T) {
	i := &NTLMInitiator{}
	if !i.Anonymous() || !isAnonymousMechanism(i) {
		t.Fatal("empty NTLM initiator is not anonymous")
	}
	if (&NTLMInitiator{User: "guest"}).Anonymous() {
		t.Fatal("guest initiator reported as anonymous")
	}
	spnego := newSpnegoClient([]Initiator{i})
	if _, _, err := spnego.initSecContext(); err != nil {
		t.Fatal(err)
	}
	if mic, err := i.MechListMIC([]byte("mechlist")); err != nil || mic != nil {
		t.Fatalf("MechListMIC before completion = %x, %v", mic, err)
	}
	if _, err := i.SessionKey(); err == nil {
		t.Fatal("anonymous initiator returned a session key")
	}
}

func TestPrepareFinalSessionSetupSkipsKeyForAnonymous(t *testing.T) {
	spnego := newSpnegoClient([]Initiator{&NTLMInitiator{}})
	if _, _, err := spnego.initSecContext(); err != nil {
		t.Fatal(err)
	}
	s := &session{conn: &conn{dialect: SMB202, requireSigning: true}}
	if err := s.prepareFinalSessionSetup([]byte("final request"), spnego); err != nil {
		t.Fatalf("anonymous final session setup failed: %v", err)
	}
	if s.signer != nil || s.verifier != nil {
		t.Fatal("anonymous session installed signing keys")
	}
}

func sessionSetupResponsePacket(status NtStatus, flags uint16, signed bool) PacketCodec {
	pkt := make([]byte, 64+9)
	copy(pkt[:4], []byte(MAGIC))
	binary.LittleEndian.PutUint16(pkt[4:6], 64)
	binary.LittleEndian.PutUint32(pkt[8:12], uint32(status))
	binary.LittleEndian.PutUint16(pkt[12:14], SMB2_SESSION_SETUP)
	hdrFlags := uint32(SMB2_FLAGS_SERVER_TO_REDIR)
	if signed {
		hdrFlags |= SMB2_FLAGS_SIGNED
	}
	binary.LittleEndian.PutUint32(pkt[16:20], hdrFlags)
	binary.LittleEndian.PutUint16(pkt[64:66], 9)
	binary.LittleEndian.PutUint16(pkt[66:68], flags)
	binary.LittleEndian.PutUint16(pkt[68:70], 72) // security buffer offset
	return PacketCodec(pkt)
}

func TestUnsignedSessionSetupAllowed(t *testing.T) {
	cases := []struct {
		name   string
		status NtStatus
		flags  uint16
		want   bool
	}{
		{"guest", STATUS_SUCCESS, SMB2_SESSION_FLAG_IS_GUEST, true},
		{"null", STATUS_SUCCESS, SMB2_SESSION_FLAG_IS_NULL, true},
		{"authenticated", STATUS_SUCCESS, 0, false},
		{"interim guest", STATUS_MORE_PROCESSING_REQUIRED, SMB2_SESSION_FLAG_IS_GUEST, false},
		{"logon failure", STATUS_LOGON_FAILURE, 0, true},
		{"account disabled", STATUS_ACCOUNT_DISABLED, 0, true},
	}
	for _, tc := range cases {
		if got := unsignedSessionSetupAllowed(sessionSetupResponsePacket(tc.status, tc.flags, false)); got != tc.want {
			t.Errorf("%s: unsignedSessionSetupAllowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTryVerifyAcceptsUnsignedGuestFinalResponseWhenSigningRequired(t *testing.T) {
	c := &conn{requireSigning: true}
	c.session = &session{conn: c, sessionId: 0}
	if err := c.tryVerify(sessionSetupResponsePacket(STATUS_SUCCESS, SMB2_SESSION_FLAG_IS_NULL, false), false); err != nil {
		t.Fatalf("unsigned null-session final response rejected: %v", err)
	}
	if err := c.tryVerify(sessionSetupResponsePacket(STATUS_SUCCESS, SMB2_SESSION_FLAG_IS_GUEST, false), false); err != nil {
		t.Fatalf("unsigned guest final response rejected: %v", err)
	}
	if err := c.tryVerify(sessionSetupResponsePacket(STATUS_SUCCESS, 0, false), false); err == nil {
		t.Fatal("unsigned authenticated final response accepted while signing is required")
	}
}

func TestTryVerifyAcceptsUnsignedSessionSetupFailureWhenSigningRequired(t *testing.T) {
	c := &conn{requireSigning: true}
	c.session = &session{conn: c, sessionId: 0}
	if err := c.tryVerify(sessionSetupResponsePacket(STATUS_LOGON_FAILURE, 0, false), false); err != nil {
		t.Fatalf("unsigned logon failure reported as %v instead of its status", err)
	}
}

func TestTryVerifyExemptsLocallyMarkedNullSession(t *testing.T) {
	// Windows grants anonymous logons with session flags 0; the client marks
	// the session as null itself, and later unsigned responses are accepted.
	c := &conn{requireSigning: true}
	c.session = &session{conn: c, sessionId: 0, sessionFlags: SMB2_SESSION_FLAG_IS_NULL}
	pkt := sessionSetupResponsePacket(STATUS_SUCCESS, 0, false)
	binary.LittleEndian.PutUint16(pkt[12:14], SMB2_TREE_CONNECT)
	if err := c.tryVerify(pkt, false); err != nil {
		t.Fatalf("unsigned response on a null session rejected: %v", err)
	}
}

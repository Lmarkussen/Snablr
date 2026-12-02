package smb

import (
	"errors"
	"testing"
)

func TestCredentialFreeAuthValidation(t *testing.T) {
	if got := NewGuestAuth("", ""); got.Username != DefaultGuestUser || got.Mode != AuthModeGuest {
		t.Fatalf("guest auth = %+v", got)
	}
	if !CredentialFree(AuthModeNull) || !CredentialFree(AuthModeGuest) || CredentialFree(AuthModePassword) {
		t.Fatal("CredentialFree misclassifies modes")
	}
	// Invalid combinations are refused before any connection is made.
	for name, auth := range map[string]Auth{
		"null with user":     {Mode: AuthModeNull, Username: "someone"},
		"null with password": {Mode: AuthModeNull, Password: "x"},
		"guest with hash":    {Mode: AuthModeGuest, Username: "Guest", NTHash: [16]byte{1}},
	} {
		if err := NewClient().ConnectWithAuth("192.0.2.1", auth); !errors.Is(err, ErrInvalidAuth) {
			t.Fatalf("%s: err = %v, want ErrInvalidAuth", name, err)
		}
	}
}

package main

import "testing"

func TestResolveCredentialFreeMode(t *testing.T) {
	mode := ""
	if err := resolveCredentialFreeMode(true, false, &mode); err != nil || mode != "null" {
		t.Fatalf("--null-session: mode=%q err=%v", mode, err)
	}
	mode = ""
	if err := resolveCredentialFreeMode(false, true, &mode); err != nil || mode != "guest" {
		t.Fatalf("--guest: mode=%q err=%v", mode, err)
	}
	mode = "guest"
	if err := resolveCredentialFreeMode(false, true, &mode); err != nil {
		t.Fatalf("--guest with --smb-auth guest: %v", err)
	}
	mode = ""
	if err := resolveCredentialFreeMode(true, true, &mode); err == nil {
		t.Fatal("--null-session with --guest accepted")
	}
	mode = "kerberos"
	if err := resolveCredentialFreeMode(true, false, &mode); err == nil {
		t.Fatal("--null-session with --smb-auth kerberos accepted")
	}
	mode = "password"
	if err := resolveCredentialFreeMode(false, false, &mode); err != nil || mode != "password" {
		t.Fatalf("no flag changed the mode: %q %v", mode, err)
	}
}

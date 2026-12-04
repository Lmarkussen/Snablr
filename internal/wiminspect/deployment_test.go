package wiminspect

import (
	"strings"
	"testing"
)

func TestIsBootImage(t *testing.T) {
	for _, tc := range []struct {
		share, path string
		want        bool
	}{
		{"DeploymentShare$", "Boot/LiteTouchPE_x64.wim", true},
		{"Deploy$", `Boot\LiteTouchPE_x86.wim`, true},
		{"Data", "old/litetouchpe_x64.wim", true},
		{"REMINST", "Boot/x64/Images/boot.wim", true},
		{"D$", "RemoteInstall/Boot/x64/Images/Custom WinPE.wim", true},
		{"MDT", "DeploymentShare/Boot/custom_x64.wim", true},
		{"Software", "Win11/sources/boot.wim", false},
		{"Software", "Boot/boot.wim", false},
		{"REMINST", "Images/Win11/install.wim", false},
		{"DeploymentShare$", "Boot/LiteTouchPE_x64.iso", false},
	} {
		if got := IsBootImage(tc.share, tc.path); got != tc.want {
			t.Errorf("IsBootImage(%q, %q) = %v, want %v", tc.share, tc.path, got, tc.want)
		}
	}
}

func TestIsDeploymentImage(t *testing.T) {
	for _, tc := range []struct {
		share, path string
		want        bool
	}{
		{"DeploymentShare$", "Boot/LiteTouchPE_x64.wim", true},
		{"REMINST", "Images/Win11/install.wim", true},
		{"MDT$", "Captures/REF-W11-2026.wim", true},
		{"D$", "DeploymentShare/Operating Systems/W11/sources/install.wim", true},
		{"Software", "ISO/W11/sources/install.wim", false},
		{"Software", "ISO/W11/sources/boot.wim", false},
		{"REMINST", "Images/Win11/install.esd", false},
	} {
		if got := IsDeploymentImage(tc.share, tc.path); got != tc.want {
			t.Errorf("IsDeploymentImage(%q, %q) = %v, want %v", tc.share, tc.path, got, tc.want)
		}
	}
}

func TestShouldInspectBootImageAboveAutomaticLimit(t *testing.T) {
	const mib = 1024 * 1024
	opts := Options{Enabled: true, AutoWIMMaxSize: 128 * mib, MaxWIMSize: 128 * mib, MaxBootImageSize: 1024 * mib}

	ok, reason := ShouldInspect(Candidate{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * mib}, opts)
	if !ok || reason != "" {
		t.Fatalf("boot image within its own limit should be inspected, got ok=%v reason=%q", ok, reason)
	}
	ok, reason = ShouldInspect(Candidate{Share: "Software", FilePath: "W11/sources/boot.wim", Name: "boot.wim", Extension: ".wim", Size: 600 * mib}, opts)
	if ok || !strings.Contains(reason, "automatic inspection limit") {
		t.Fatalf("installation media boot.wim must keep the automatic limit, got ok=%v reason=%q", ok, reason)
	}
	ok, _ = ShouldInspect(Candidate{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 2048 * mib}, opts)
	if ok {
		t.Fatal("boot image above the boot image limit must not be inspected")
	}
	opts.Enabled = false
	ok, reason = ShouldInspect(Candidate{Share: "DeploymentShare$", FilePath: "Boot/LiteTouchPE_x64.wim", Name: "LiteTouchPE_x64.wim", Extension: ".wim", Size: 600 * mib}, opts)
	if ok || reason != "wim inspection disabled" {
		t.Fatalf("disabled WIM inspection must win, got ok=%v reason=%q", ok, reason)
	}
}

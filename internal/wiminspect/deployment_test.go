package wiminspect

import "testing"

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

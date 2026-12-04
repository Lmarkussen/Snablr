package app

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"snablr/internal/config"
	"snablr/internal/smb"
)

// builtinShareGuesses are share names a null-session or guest scan tries on a
// host that refuses to list its shares. They are common defaults of Windows
// roles, NAS products, scanners and backup tools, and names organisations
// (including Norwegian ones) often give file shares. The administrative
// shares ADMIN$ and C$ are left out: they never accept null or guest logons.
var builtinShareGuesses = []string{
	// Windows roles and Microsoft products
	"SYSVOL", "NETLOGON", "Users", "CertEnroll", "REMINST", "WsusContent", "UpdateServicesPackages",
	"SCCMContentLib$", "SMS_DP$", "SMSPKGC$", "DeploymentShare$", "DeploymentShare", "Profiles$", "Home$", "Users$",
	// NAS products
	"homes", "home", "photo", "video", "music", "web", "NetBackup", "surveillance", "Multimedia",
	"Download", "Recordings", "SmartWare", "TimeMachine", "TimeMachineBackup", "media", "usbshare1", "Volume_1",
	// Scanners and copiers
	"Scans", "Scan", "Scanner", "ScanToFolder", "Skann", "Skanning", "Skanner",
	// Software distribution and backups
	"Software", "Install", "Installs", "Installers", "Apps", "Applications", "Deploy", "Packages", "Drivers",
	"ISO", "Images", "Backup", "Backups", "Veeam", "VeeamBackup", "SQLBackup",
	// Common file share names
	"Public", "Share", "Shares", "Shared", "Data", "Common", "Company", "Transfer", "Temp", "tmp", "IT",
	"Admin", "Documents", "Files", "FileShare", "Projects", "Archive", "Profiles", "Finance", "HR", "Logs",
	// Norwegian file share names
	"Felles", "Fellesdata", "Fellesområde", "Fellesomrade", "Felles$", "Hjemme", "Hjemmeområde", "Hjemmeomrade",
	"Hjemmekatalog", "Avdeling", "Avdelinger", "Økonomi", "Okonomi", "Personal", "Lønn", "Lonn", "Arkiv",
	"Prosjekt", "Prosjekter", "Programvare", "Utveksling", "Kontor",
}

// shareGuessNames returns the share names to try on a host that refuses to
// list its shares, or nil when the scan does not guess. Only null-session
// and guest scans guess; stealth scans guess only from an explicit
// --share-wordlist, since every guess is a share connection.
func shareGuessNames(scan config.ScanConfig) ([]string, error) {
	if !smb.CredentialFree(smb.AuthMode(strings.ToLower(strings.TrimSpace(scan.SMBAuth)))) {
		return nil, nil
	}
	if path := strings.TrimSpace(scan.ShareWordlist); path != "" {
		return loadShareWordlist(path)
	}
	if scan.Stealth {
		return nil, nil
	}
	return append([]string(nil), builtinShareGuesses...), nil
}

// loadShareWordlist reads one share name per line; blank lines and lines
// starting with # are ignored.
func loadShareWordlist(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--share-wordlist: %w", err)
	}
	defer file.Close()
	var names []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		name := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		names = append(names, name)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("--share-wordlist: %w", err)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("--share-wordlist: %s holds no share names", path)
	}
	return names, nil
}

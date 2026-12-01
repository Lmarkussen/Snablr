package findings

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"snablr/internal/credentialanalysis"
	"snablr/internal/store"
)

func TestCredentialExportCarriesSecretsLocationsAndFileTimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snablr.db")
	state, err := store.Open(path, store.Options{ScanID: "creds", SnablrVersion: "test", Semantics: "synthetic", QueueSize: 8, BatchSize: 1, FlushEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)
	if err := state.RecordFile("file-1", "fs01", "it", "scripts/deploy.ps1", "complete", "synthetic", 10, modified, modified, modified, modified); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []credentialanalysis.Candidate{
		{CredentialType: "password", Identity: `CORP\svc_backup`, Value: "SyntheticPassword!", Verification: credentialanalysis.Confirmed, Host: "FS01", Share: "IT", Path: "scripts/deploy.ps1"},
		{CredentialType: "nt_hash", Identity: "admin", Value: "8846f7eaee8fb117ad06bdd830b7586c", Verification: credentialanalysis.Review, Host: "FS01", Share: "Backup", Path: "dump.txt"},
		{CredentialType: "credential indicator", Identity: "nobody", Material: credentialanalysis.MaterialCorrelation, Verification: credentialanalysis.Review, Host: "FS01", Share: "IT", Path: "readme.txt"},
	} {
		if err := state.RecordCredential(candidate); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.SetScanStatus(store.StatusCompleted, modified); err != nil {
		t.Fatal(err)
	}
	if err := state.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	provider, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	destination := filepath.Join(t.TempDir(), "creds.json")
	count, err := provider.ExportCredentials(context.Background(), "", destination)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("exported %d credentials, want the 2 carrying secret values", count)
	}
	info, err := os.Stat(destination)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode = %v, %v", info, err)
	}
	data, _ := os.ReadFile(destination)
	var document struct {
		Format      string `json:"format"`
		Version     int    `json:"version"`
		ScanID      string `json:"scan_id"`
		Credentials []struct {
			Type, Identity, Value, Verification, Host, Share, Path string
			Modified                                               *time.Time `json:"modified"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("export is not JSON: %v\n%s", err, data)
	}
	if document.Format != CredentialExportFormat || document.Version != 1 || document.ScanID != "creds" {
		t.Fatalf("header = %+v", document)
	}
	byType := map[string]int{}
	for index, credential := range document.Credentials {
		byType[credential.Type] = index
	}
	password := document.Credentials[byType["password"]]
	if password.Value != "SyntheticPassword!" || password.Identity != `CORP\svc_backup` || password.Modified == nil || !password.Modified.Equal(modified) {
		t.Fatalf("password = %+v", password)
	}
	hash := document.Credentials[byType["nt_hash"]]
	if hash.Value != "8846f7eaee8fb117ad06bdd830b7586c" || hash.Verification != "review" || hash.Modified != nil {
		t.Fatalf("hash = %+v", hash)
	}
	if _, err := provider.ExportCredentials(context.Background(), "", destination); err == nil {
		t.Fatal("an existing export was overwritten")
	}
}

package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"snablr/internal/credentialanalysis"
)

// CredentialExportFormat names the credential export so a consumer such as
// PwnFlow recognises it.
const CredentialExportFormat = "snablr-credentials"

// credentialExportRecord is one recovered secret with where it was found.
// Unlike every other export this one carries the secret value: it is the
// explicit, operator-requested hand-off of credential material, written
// 0600 and never overwriting an existing file.
type credentialExportRecord struct {
	Verification string     `json:"verification"`
	Type         string     `json:"type"`
	Identity     string     `json:"identity,omitempty"`
	Domain       string     `json:"domain,omitempty"`
	Value        string     `json:"value"`
	Host         string     `json:"host,omitempty"`
	Share        string     `json:"share,omitempty"`
	Path         string     `json:"path,omitempty"`
	Container    string     `json:"container,omitempty"`
	Locations    []string   `json:"locations,omitempty"`
	Modified     *time.Time `json:"modified,omitempty"`
}

// ExportCredentials writes the recovered secret material of one scan:
// credentials that carry an actual secret (passwords, hashes, tokens, keys),
// confirmed and review alike, with the share location and the file's
// modification time.
func (p *Provider) ExportCredentials(ctx context.Context, scanID, destination string) (int, error) {
	scan, err := p.exportScan(ctx, scanID)
	if err != nil {
		return 0, err
	}
	file, commit, err := newExclusiveExportFile(destination)
	if err != nil {
		return 0, fmt.Errorf("create credential export: %w", err)
	}
	committed := false
	defer func() {
		if committed {
			_ = commit.Close()
		} else {
			_ = commit.Abort()
		}
	}()
	header := struct {
		Format  string `json:"format"`
		Version int    `json:"version"`
		ScanID  string `json:"scan_id"`
		Targets string `json:"targets,omitempty"`
	}{CredentialExportFormat, 1, scan.ID, scan.Targets}
	encodedHeader, err := json.Marshal(header)
	if err != nil {
		return 0, err
	}
	// The header object is reopened to append the credentials array.
	if _, err := io.WriteString(file, strings.TrimSuffix(string(encodedHeader), "}")+",\n  \"credentials\": [\n"); err != nil {
		return 0, err
	}
	modified, err := p.db.PrepareContext(ctx, `SELECT modified_at FROM files WHERE scan_id=? AND host=? AND share=? AND path=? LIMIT 1`)
	if err != nil {
		return 0, err
	}
	defer modified.Close()
	count := 0
	var after int64
	for {
		rows, err := p.db.QueryContext(ctx, `SELECT id,COALESCE(value,''),payload FROM credentials WHERE scan_id=? AND id>? ORDER BY id LIMIT ?`, scan.ID, after, PageSize)
		if err != nil {
			return count, fmt.Errorf("read persisted credentials: %w", err)
		}
		var page []credentialExportRecord
		read := 0
		for rows.Next() {
			var id int64
			var value, payload string
			if err := rows.Scan(&id, &value, &payload); err != nil {
				rows.Close()
				return count, err
			}
			after, read = id, read+1
			var candidate credentialanalysis.Candidate
			if err := json.Unmarshal([]byte(payload), &candidate); err != nil {
				continue
			}
			if strings.TrimSpace(value) == "" || !credentialanalysis.IsSecretMaterialType(candidate.CredentialType) {
				continue
			}
			page = append(page, credentialExportRecord{
				Verification: string(candidate.Verification), Type: candidate.CredentialType, Identity: candidate.Identity, Domain: candidate.Domain,
				Value: value, Host: candidate.Host, Share: candidate.Share, Path: candidate.Path, Container: candidate.Container, Locations: candidate.Locations,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return count, err
		}
		rows.Close()
		for _, record := range page {
			if when := fileModified(ctx, modified, scan.ID, record.Host, record.Share, record.Path); !when.IsZero() {
				record.Modified = &when
			}
			if count > 0 {
				if _, err := io.WriteString(file, ",\n"); err != nil {
					return count, err
				}
			}
			if _, err := io.WriteString(file, "    "); err != nil {
				return count, err
			}
			if err := encodeCompact(file, record); err != nil {
				return count, err
			}
			count++
		}
		if read < PageSize {
			break
		}
	}
	if _, err := io.WriteString(file, "\n  ]\n}\n"); err != nil {
		return count, err
	}
	if err := commit.Close(); err != nil {
		return count, err
	}
	committed = true
	return count, nil
}

// fileModified looks up the scanned file's modification time; Snablr keeps
// host and share names lower case.
func fileModified(ctx context.Context, statement *sql.Stmt, scanID, host, share, path string) time.Time {
	if host == "" || path == "" {
		return time.Time{}
	}
	for _, candidate := range [][2]string{{strings.ToLower(host), strings.ToLower(share)}, {host, share}} {
		var value sql.NullString
		if err := statement.QueryRowContext(ctx, scanID, candidate[0], candidate[1], path).Scan(&value); err != nil || !value.Valid {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, value.String); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

package sharepoint

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"snablr/internal/smb"
)

// ListExportSuffix marks the virtual path of a list's items rendered as CSV.
// The path before it is the list's default view, so the displayed URL opens
// the list; the ".csv" ending makes the scanner read the export as a table.
const ListExportSuffix = "?export=items.csv"

// listTemplates are the list templates whose items hold text people type:
// custom list, links, announcements, contacts, events, tasks, discussion
// board, custom datasheet list, project tasks, tasks (2013+), issues.
var listTemplates = map[int]bool{100: true, 103: true, 104: true, 105: true, 106: true, 107: true, 108: true, 120: true, 150: true, 171: true, 1100: true}

// exportFieldTypes are the column types rendered into a list export.
var exportFieldTypes = map[string]bool{"Text": true, "Note": true, "Number": true, "Integer": true, "Currency": true, "Choice": true, "URL": true}

// maxExportRows bounds the rows rendered from one list.
const maxExportRows = 20000

type listRef struct {
	webURL string
	id     string
}

// walkList reports a list's item attachments under their URL and the list's
// items as one virtual CSV export.
func (c *Client) walkList(webURL string, web webInfo, list listSummary, opts smb.WalkOptions, fn func(smb.RemoteFile) error) error {
	if list.ItemCount == 0 {
		return nil
	}
	view := relativeTo(web.serverRelative, list.DefaultViewURL)
	if view == "" {
		view = relativeTo(web.serverRelative, list.RootFolder.ServerRelativeURL) + "/AllItems.aspx"
	}
	exportPath := view + ListExportSuffix
	if pathAllowed(view, opts) {
		c.mu.Lock()
		c.exports[strings.ToLower(shareName(web.serverRelative)+"|"+exportPath)] = listRef{webURL: webURL, id: list.ID}
		c.mu.Unlock()
		modified, _ := time.Parse(time.RFC3339, list.LastItemModifiedDate)
		file := remoteFile(c.originString(), web, exportPath, int64(list.ItemCount)*256, modified)
		file.Name, file.Extension = path.Base(view)+ListExportSuffix, ".csv"
		if err := fn(file); err != nil {
			return err
		}
	}
	lastID := 0
	for {
		query := fmt.Sprintf("%s/_api/web/lists(guid'%s')/items?$select=ID,Attachments&$filter=ID%%20gt%%20%d&$orderby=ID&$top=%d", webURL, list.ID, lastID, itemPageSize)
		var page struct {
			Value []struct {
				ID          int  `json:"ID"`
				Attachments bool `json:"Attachments"`
			} `json:"value"`
		}
		if err := c.getJSON(query, &page); err != nil {
			return fmt.Errorf("list items of %s: %w", view, err)
		}
		for _, item := range page.Value {
			if item.ID > lastID {
				lastID = item.ID
			}
			if !item.Attachments {
				continue
			}
			var files struct {
				Value []struct {
					FileName          string `json:"FileName"`
					ServerRelativeURL string `json:"ServerRelativeUrl"`
				} `json:"value"`
			}
			if err := c.getJSON(fmt.Sprintf("%s/_api/web/lists(guid'%s')/items(%d)/AttachmentFiles", webURL, list.ID, item.ID), &files); err != nil {
				if isAccessError(err) {
					continue
				}
				return err
			}
			for _, attachment := range files.Value {
				rel := relativeTo(web.serverRelative, attachment.ServerRelativeURL)
				if rel == "" || !pathAllowed(rel, opts) {
					continue
				}
				if err := fn(remoteFile(c.originString(), web, rel, 0, time.Time{})); err != nil {
					return err
				}
			}
		}
		if len(page.Value) < itemPageSize {
			return nil
		}
	}
}

// renderListExport renders a list's text columns as CSV: a header of the
// column titles, then one row per item.
func (c *Client) renderListExport(ref listRef, limit int64) ([]byte, error) {
	var fields struct {
		Value []struct {
			InternalName  string `json:"InternalName"`
			Title         string `json:"Title"`
			TypeAsString  string `json:"TypeAsString"`
			Hidden        bool   `json:"Hidden"`
			ReadOnlyField bool   `json:"ReadOnlyField"`
		} `json:"value"`
	}
	if err := c.getJSON(fmt.Sprintf("%s/_api/web/lists(guid'%s')/fields?$select=InternalName,Title,TypeAsString,Hidden,ReadOnlyField", ref.webURL, ref.id), &fields); err != nil {
		return nil, err
	}
	var names, titles []string
	seen := map[string]bool{}
	for _, field := range fields.Value {
		if field.Hidden || field.ReadOnlyField || !exportFieldTypes[field.TypeAsString] || seen[field.InternalName] {
			continue
		}
		if strings.HasPrefix(field.InternalName, "_") || field.InternalName == "ContentType" {
			continue
		}
		seen[field.InternalName] = true
		names = append(names, field.InternalName)
		titles = append(titles, field.Title)
	}
	if len(names) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(titles)
	lastID, rows := 0, 0
	for rows < maxExportRows {
		query := fmt.Sprintf("%s/_api/web/lists(guid'%s')/items?$select=ID,%s&$filter=ID%%20gt%%20%d&$orderby=ID&$top=%d", ref.webURL, ref.id, strings.Join(names, ","), lastID, itemPageSize)
		var page struct {
			Value []map[string]any `json:"value"`
		}
		if err := c.getJSON(query, &page); err != nil {
			return nil, err
		}
		for _, item := range page.Value {
			if id, ok := item["ID"].(float64); ok && int(id) > lastID {
				lastID = int(id)
			}
			record := make([]string, len(names))
			for i, name := range names {
				record[i] = fieldText(item[name])
			}
			_ = w.Write(record)
			rows++
		}
		w.Flush()
		if limit > 0 && int64(buf.Len()) > limit {
			break
		}
		if len(page.Value) < itemPageSize {
			break
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// fieldText renders a list field value: text and numbers as they are, a
// hyperlink as its URL and description.
func fieldText(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case map[string]any:
		var parts []string
		for _, key := range []string{"Url", "Description"} {
			if s, ok := v[key].(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) == 0 {
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if s, ok := v[key].(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, " ")
	default:
		return fmt.Sprint(v)
	}
}

// exportRef returns the list behind a virtual export path.
func (c *Client) exportRef(share, filePath string) (listRef, bool) {
	rel := strings.Trim(strings.ReplaceAll(filePath, `\`, "/"), "/")
	if !strings.HasSuffix(rel, ListExportSuffix) {
		return listRef{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ref, ok := c.exports[strings.ToLower(share+"|"+rel)]
	return ref, ok
}

func (c *Client) readExport(share, filePath string, ref listRef, limit int64, prefix bool) ([]byte, error) {
	data, err := c.renderListExport(ref, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s on %s: %w", filePath, share, err)
	}
	if limit > 0 && int64(len(data)) > limit {
		if !prefix {
			return nil, fmt.Errorf("%w: %s on %s exceeded the read limit", ErrFileTooLarge, filePath, share)
		}
		data = data[:limit]
	}
	return data, nil
}

func isAccessError(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist))
}

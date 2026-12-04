package sharepoint

import (
	"net/url"
	"strings"
)

// DisplayURL formats a SharePoint host (origin), share (site) and path as
// the readable URL shown to operators, for example
// "http://intranet/sites/hr/Shared Documents/lonn.txt". Separators are
// forward slashes; container members ("doc.docx!word/document.xml") are
// kept as they are. The share root is shown with a trailing slash.
func DisplayURL(host, share, path string) string {
	base := strings.TrimRight(strings.TrimSpace(host), "/") + "/" + strings.Trim(strings.TrimSpace(share), "/")
	base = strings.TrimRight(base, "/")
	rel := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(path), `\`, "/"), "/")
	return base + "/" + rel
}

// HrefURL is DisplayURL with each path segment percent-encoded, for links.
// Container members after "!" are left out: the link opens the file.
func HrefURL(host, share, path string) string {
	if idx := strings.Index(path, "!"); idx >= 0 {
		path = path[:idx]
	}
	// A list export links to the list's view; the query is not part of a
	// segment.
	path = strings.TrimSuffix(path, ListExportSuffix)
	segments := strings.Split(strings.Trim(strings.Trim(strings.TrimSpace(share), "/")+"/"+strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(path), `\`, "/"), "/"), "/"), "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.TrimRight(strings.TrimSpace(host), "/") + "/" + strings.Join(segments, "/")
}

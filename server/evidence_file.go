package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// evidenceFileDeniedType keeps target-controlled files from executing in the
// console's origin: they are served as inert text with nosniff.
var evidenceFileDeniedType = map[string]bool{
	".html": true, ".htm": true, ".xhtml": true, ".svg": true, ".xml": true,
	".js": true, ".mjs": true,
}

func (s *Server) taskEvidenceFile(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	rel := strings.TrimSpace(r.URL.Query().Get("path"))
	full, err := resolveEvidenceFile(filepath.Join(s.m.dir, "tasks", t.ID), rel)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		writeErr(w, http.StatusNotFound, "evidence file not found")
		return
	}
	ext := strings.ToLower(filepath.Ext(full))
	if evidenceFileDeniedType[ext] {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else if ct := contentTypeByExt(ext); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, filepath.Base(full)))
	http.ServeFile(w, r, full)
}

// resolveEvidenceFile turns a manifest-relative path into an absolute path inside
// the task directory. It keeps the evidence rule that backslashes, absolute paths,
// empty/"."/".." segments are refused, and confined additionally stops an escaping
// symlink.
func resolveEvidenceFile(root, rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("path is required")
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid evidence path")
		}
	}
	abs, err := confined(root, rel, nil)
	if err != nil {
		return "", fmt.Errorf("invalid evidence path")
	}
	return abs, nil
}

func contentTypeByExt(ext string) string {
	switch ext {
	case ".json", ".jsonl", ".ndjson":
		return "application/json; charset=utf-8"
	case ".txt", ".log", ".md", ".csv", ".tsv", ".out", ".err", ".http", ".har", ".yaml", ".yml",
		".ini", ".conf", ".cfg", ".env", ".sql", ".py", ".sh", ".php", ".asp", ".aspx", ".jsp", ".hdr", ".req", ".resp":
		return "text/plain; charset=utf-8"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	default:
		return "application/octet-stream"
	}
}

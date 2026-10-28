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

// resolveEvidenceFile turns a manifest-relative path into an absolute path and
// refuses anything that escapes the task directory. Absolute paths, drive
// letters, backslashes and ".." segments are all rejected before the join so the
// guard does not rely on the platform's path handling alone.
func resolveEvidenceFile(root, rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("path is required")
	}
	if strings.ContainsAny(rel, "\\\x00") || strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid evidence path")
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid evidence path")
		}
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("invalid evidence path")
	}
	absFull, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(rel)))
	if err != nil {
		return "", fmt.Errorf("invalid evidence path")
	}
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid evidence path")
	}
	return absFull, nil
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

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const maxCollectedFileBytes = 64 << 20

var (
	maxCollectedFiles           = 100
	maxCollectedTaskBytes int64 = 1 << 30
)

type collectedEvidence struct {
	Label  string `json:"label,omitempty"`
	Source string `json:"source"`
	Stored string `json:"stored"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func (s *Server) taskEvidenceCollect(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var body struct {
		Files []struct {
			Path  string `json:"path"`
			Label string `json:"label"`
		} `json:"files"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(body.Files) == 0 {
		writeErr(w, http.StatusBadRequest, "files required")
		return
	}
	root := filepath.Join(s.m.dir, "tasks", t.ID, "collected")
	type sourceFile struct {
		path  string
		label string
		info  os.FileInfo
	}
	files := make([]sourceFile, 0, len(body.Files))
	var requestBytes int64
	var out []collectedEvidence
	for _, f := range body.Files {
		src := strings.TrimSpace(f.Path)
		if src == "" {
			continue
		}
		info, err := os.Lstat(src)
		if err != nil || !info.Mode().IsRegular() {
			writeErr(w, http.StatusBadRequest, "not a regular file: "+filepath.Base(src))
			return
		}
		if info.Size() > maxCollectedFileBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "file exceeds collector size bound")
			return
		}
		files = append(files, sourceFile{path: src, label: f.Label, info: info})
		requestBytes += info.Size()
	}
	storedFiles, storedBytes, err := collectorUsage(root)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "collector unavailable")
		return
	}
	if storedFiles+len(files) > maxCollectedFiles || storedBytes > maxCollectedTaskBytes || requestBytes > maxCollectedTaskBytes-storedBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "evidence collection exceeds task limit")
		return
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "collector unavailable")
		return
	}
	for _, f := range files {
		sum, stored, err := copyIntoCollector(f.path, root)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "copy failed")
			return
		}
		out = append(out, collectedEvidence{Label: f.label, Source: f.path, Stored: stored, Size: f.info.Size(), SHA256: sum})
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	_ = os.WriteFile(filepath.Join(root, "index.json"), raw, 0o600)
	writeJSON(w, http.StatusOK, map[string]any{"collected": out})
}

func collectorUsage(root string) (files int, bytes int64, err error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	for _, entry := range entries {
		if entry.Name() == "index.json" || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return 0, 0, err
		}
		files++
		bytes += info.Size()
	}
	return files, bytes, nil
}

func copyIntoCollector(src, root string) (sum, stored string, err error) {
	in, err := os.Open(src)
	if err != nil {
		return "", "", err
	}
	defer in.Close()
	h := sha256.New()
	tmp := filepath.Join(root, ".incoming")
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	if _, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxCollectedFileBytes)); err != nil {
		out.Close()
		os.Remove(tmp)
		return "", "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	sum = hex.EncodeToString(h.Sum(nil))
	name := fmt.Sprintf("%s-%s", sum[:12], filepath.Base(src))
	final := filepath.Join(root, name)
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	return sum, name, nil
}

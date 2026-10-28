package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const maxCollectedFileBytes = 64 << 20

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
	if err := os.MkdirAll(root, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "collector unavailable")
		return
	}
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
		sum, stored, err := copyIntoCollector(src, root)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "copy failed")
			return
		}
		out = append(out, collectedEvidence{Label: f.Label, Source: src, Stored: stored, Size: info.Size(), SHA256: sum})
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	_ = os.WriteFile(filepath.Join(root, "index.json"), raw, 0o600)
	writeJSON(w, http.StatusOK, map[string]any{"collected": out})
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

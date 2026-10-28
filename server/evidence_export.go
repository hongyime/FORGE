package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type evidenceFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type evidenceManifest struct {
	TaskID        string         `json:"task_id"`
	GeneratedAt   string         `json:"generated_at"`
	Files         []evidenceFile `json:"files"`
	TotalBytes    int64          `json:"total_bytes"`
	ActivityCount int            `json:"activity_count"`
}

func (s *Server) taskEvidenceManifest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	man, err := s.buildEvidenceManifest(t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, man)
}

func (s *Server) taskEvidenceExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	man, err := s.buildEvidenceManifest(t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	activities := []byte("[]")
	if t.Store != nil {
		if acts, _, err := t.Store.ActivityList(nil, 0, 10000); err == nil {
			if raw, err := json.MarshalIndent(acts, "", "  "); err == nil {
				activities = raw
			}
		}
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=forge-task-%s-evidence.zip", t.ID))
	zw := zip.NewWriter(w)
	defer zw.Close()
	if err := writeZipBytes(zw, "manifest.json", marshalIndentJSON(man)); err != nil {
		return
	}
	if err := writeZipBytes(zw, "activity.json", activities); err != nil {
		return
	}
	root := filepath.Join(s.m.dir, "tasks", t.ID)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		return addZipFile(zw, filepath.ToSlash(filepath.Join("files", rel)), path)
	})
}

func (s *Server) buildEvidenceManifest(t *Task) (evidenceManifest, error) {
	man := evidenceManifest{TaskID: t.ID, GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	root := filepath.Join(s.m.dir, "tasks", t.ID)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		sum, err := fileSHA256(path)
		if err != nil {
			return nil
		}
		man.Files = append(man.Files, evidenceFile{Path: filepath.ToSlash(rel), Size: info.Size(), SHA256: sum})
		man.TotalBytes += info.Size()
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return man, err
	}
	sort.Slice(man.Files, func(i, j int) bool { return man.Files[i].Path < man.Files[j].Path })
	if t.Store != nil {
		if acts, _, err := t.Store.ActivityList(nil, 0, 10000); err == nil {
			man.ActivityCount = len(acts)
		}
	}
	return man, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeZipBytes(zw *zip.Writer, name string, data []byte) error {
	f, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func addZipFile(zw *zip.Writer, name, path string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	return err
}

func marshalIndentJSON(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return raw
}

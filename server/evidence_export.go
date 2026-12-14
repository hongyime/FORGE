package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"forge/traffic"
)

type evidenceFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type evidenceManifest struct {
	TaskID           string                    `json:"task_id"`
	GeneratedAt      string                    `json:"generated_at"`
	Files            []evidenceFile            `json:"files"`
	TotalBytes       int64                     `json:"total_bytes"`
	ActivityCount    int                       `json:"activity_count"`
	PassthroughHosts []traffic.PassthroughHost `json:"passthrough_hosts,omitempty"`
}

// maxEvidenceZipBytes caps one ZIP export. Above it the export is refused
// rather than streaming an unbounded archive.
var maxEvidenceZipBytes int64 = 2 << 30

// evidenceHashFile is a seam so tests can count re-hashing without fixtures
// large enough to make the cost observable.
var evidenceHashFile = fileSHA256

type evidenceZipFile struct {
	name string
	root string
	rel  string
	size int64
	sha  string
}

func (s *Server) taskEvidenceManifest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	man, _, err := s.scanEvidence(t)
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
	man, files, err := s.scanEvidence(t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if man.TotalBytes > maxEvidenceZipBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "evidence export exceeds size limit")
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
	tmp, err := os.CreateTemp(s.m.dir, ".forge-evidence-*.zip")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to build evidence export")
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := writeEvidenceZIP(tmp, man, activities, files); err != nil {
		tmp.Close()
		writeErr(w, http.StatusInternalServerError, "failed to build evidence export")
		return
	}
	if err := tmp.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to build evidence export")
		return
	}
	tmp, err = os.Open(tmpName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to build evidence export")
		return
	}
	defer tmp.Close()
	info, err := tmp.Stat()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to build evidence export")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=forge-task-%s-evidence.zip", t.ID))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	_, _ = io.Copy(w, tmp)
}

var evidenceZipAddFile = addZipFile

func writeEvidenceZIP(dst io.Writer, man evidenceManifest, activities []byte, files []evidenceZipFile) error {
	zw := zip.NewWriter(dst)
	for _, f := range files {
		if err := evidenceZipAddFile(zw, f); err != nil {
			return err
		}
	}
	if err := writeZipBytes(zw, "manifest.json", marshalIndentJSON(man)); err != nil {
		return err
	}
	if err := writeZipBytes(zw, "activity.json", activities); err != nil {
		return err
	}
	return zw.Close()
}

func (s *Server) buildEvidenceManifest(t *Task) (evidenceManifest, error) {
	man, _, err := s.scanEvidence(t)
	return man, err
}

// scanEvidence walks the task directory once, returning both the manifest and
// the files to stream into the ZIP. Every file is hashed so the manifest never
// relies on metadata that can be preserved across a rewrite.
func (s *Server) scanEvidence(t *Task) (evidenceManifest, []evidenceZipFile, error) {
	man := evidenceManifest{TaskID: t.ID, GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	root := filepath.Join(s.m.dir, "tasks", t.ID)
	var files []evidenceZipFile
	err := rootWalk(root, func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		// A symlink is dropped instead of followed; reopening it through os.Root at
		// ZIP time would refuse an escape anyway, and hashing must not read it.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		name := filepath.ToSlash(rel)
		path := filepath.Join(root, filepath.FromSlash(name))
		sum, err := evidenceHashFile(path)
		if err != nil {
			return nil
		}
		man.Files = append(man.Files, evidenceFile{Path: name, Size: info.Size(), SHA256: sum})
		man.TotalBytes += info.Size()
		files = append(files, evidenceZipFile{name: "files/" + name, root: root, rel: name, size: info.Size(), sha: sum})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return man, nil, err
	}
	sort.Slice(man.Files, func(i, j int) bool { return man.Files[i].Path < man.Files[j].Path })
	if t.Store != nil {
		if acts, _, err := t.Store.ActivityList(nil, 0, 10000); err == nil {
			man.ActivityCount = len(acts)
		}
	}
	if s.m != nil {
		if tr := s.m.Traffic(); tr != nil {
			if ph, err := tr.PassthroughHosts(); err == nil && len(ph) > 0 {
				man.PassthroughHosts = ph
			}
		}
	}
	return man, files, nil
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

func addZipFile(zw *zip.Writer, f evidenceZipFile) error {
	src, err := rootOpen(f.root, f.rel)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := zw.Create(f.name)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return err
	}
	if n != f.size || hex.EncodeToString(h.Sum(nil)) != f.sha {
		return fmt.Errorf("evidence file changed while exporting: %s", f.rel)
	}
	return nil
}

func marshalIndentJSON(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return raw
}

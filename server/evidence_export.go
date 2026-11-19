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
	"sync"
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

// maxEvidenceZipBytes caps one ZIP export. Above it the export is refused
// rather than streaming an unbounded archive.
var maxEvidenceZipBytes int64 = 2 << 30

// evidenceHashFile is a seam so tests can count re-hashing without fixtures
// large enough to make the cost observable.
var evidenceHashFile = fileSHA256

type evidenceCacheEntry struct {
	size  int64
	mtime int64
	sha   string
}

// evidenceCache is keyed by task root directory; each scan replaces the whole
// per-task map so deleted files drop out. Maps are replaced, never mutated.
var (
	evidenceCacheMu sync.Mutex
	evidenceCache   = map[string]map[string]evidenceCacheEntry{}
)

type evidenceZipFile struct {
	name string
	root string
	rel  string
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
	if err := writeZipBytes(zw, "manifest.json", marshalIndentJSON(man)); err != nil {
		return err
	}
	if err := writeZipBytes(zw, "activity.json", activities); err != nil {
		return err
	}
	for _, f := range files {
		if err := evidenceZipAddFile(zw, f); err != nil {
			return err
		}
	}
	return zw.Close()
}

func (s *Server) buildEvidenceManifest(t *Task) (evidenceManifest, error) {
	man, _, err := s.scanEvidence(t)
	return man, err
}

// scanEvidence walks the task directory once, returning both the manifest and
// the files to stream into the ZIP. A file's previous SHA256 is reused when
// size and mtime are unchanged; only new or changed files are hashed.
//
// shortcut: a same-size rewrite that also preserves mtime is not detected;
// upgrade to content sampling if that becomes a real threat model.
func (s *Server) scanEvidence(t *Task) (evidenceManifest, []evidenceZipFile, error) {
	man := evidenceManifest{TaskID: t.ID, GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	root := filepath.Join(s.m.dir, "tasks", t.ID)
	evidenceCacheMu.Lock()
	prev := evidenceCache[root]
	evidenceCacheMu.Unlock()
	next := make(map[string]evidenceCacheEntry, len(prev))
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
		entry := evidenceCacheEntry{size: info.Size(), mtime: info.ModTime().UnixNano()}
		if old, ok := prev[name]; ok && old.size == entry.size && old.mtime == entry.mtime {
			entry.sha = old.sha
		} else {
			sum, err := evidenceHashFile(path)
			if err != nil {
				return nil
			}
			entry.sha = sum
		}
		next[name] = entry
		man.Files = append(man.Files, evidenceFile{Path: name, Size: entry.size, SHA256: entry.sha})
		man.TotalBytes += entry.size
		files = append(files, evidenceZipFile{name: "files/" + name, root: root, rel: name})
		return nil
	})
	evidenceCacheMu.Lock()
	if len(next) == 0 {
		delete(evidenceCache, root)
	} else {
		evidenceCache[root] = next
	}
	evidenceCacheMu.Unlock()
	if err != nil && !os.IsNotExist(err) {
		return man, nil, err
	}
	sort.Slice(man.Files, func(i, j int) bool { return man.Files[i].Path < man.Files[j].Path })
	if t.Store != nil {
		if acts, _, err := t.Store.ActivityList(nil, 0, 10000); err == nil {
			man.ActivityCount = len(acts)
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

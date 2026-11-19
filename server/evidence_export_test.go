package server

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func evidenceExportServer(t *testing.T) (s *Server, taskID, fileA, fileB string) {
	t.Helper()
	dir := t.TempDir()
	taskID = "task-evidence-export"
	root := filepath.Join(dir, "tasks", taskID)
	if err := os.MkdirAll(filepath.Join(root, "scans"), 0o755); err != nil {
		t.Fatal(err)
	}
	fileA = filepath.Join(root, "scans", "a.txt")
	fileB = filepath.Join(root, "b.txt")
	if err := os.WriteFile(fileA, []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("bravo"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: dir, tasks: map[string]*Task{taskID: {ID: taskID}}}
	return &Server{m: m}, taskID, fileA, fileB
}

func countEvidenceHashes(t *testing.T) map[string]int {
	t.Helper()
	orig := evidenceHashFile
	calls := map[string]int{}
	evidenceHashFile = func(path string) (string, error) {
		calls[path]++
		return orig(path)
	}
	t.Cleanup(func() { evidenceHashFile = orig })
	return calls
}

func TestEvidenceManifestReusesHashesUntilFileChanges(t *testing.T) {
	s, taskID, fileA, fileB := evidenceExportServer(t)
	calls := countEvidenceHashes(t)
	task, ok := s.m.Task(taskID)
	if !ok {
		t.Fatal("task missing")
	}

	first, _, err := s.scanEvidence(task)
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if len(first.Files) != 2 {
		t.Fatalf("files = %d, want 2", len(first.Files))
	}
	if calls[fileA] != 1 || calls[fileB] != 1 {
		t.Fatalf("first scan hashes = %v, want each file once", calls)
	}
	firstHash := first.Files[0].SHA256

	clear(calls)
	second, _, err := s.scanEvidence(task)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("second scan re-hashed %v, want no hashing", calls)
	}
	if second.Files[0].SHA256 != firstHash {
		t.Fatalf("cached hash changed: %q != %q", second.Files[0].SHA256, firstHash)
	}

	info, err := os.Stat(fileA)
	if err != nil {
		t.Fatal(err)
	}
	touched := info.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(fileA, touched, touched); err != nil {
		t.Fatal(err)
	}
	clear(calls)
	if _, _, err := s.scanEvidence(task); err != nil {
		t.Fatalf("third scan: %v", err)
	}
	if len(calls) != 1 || calls[fileA] != 1 {
		t.Fatalf("after touch hashes = %v, want only %s", calls, fileA)
	}

	// Deleting a file evicts its cache entry and hashes nothing that remains.
	if err := os.Remove(fileB); err != nil {
		t.Fatal(err)
	}
	clear(calls)
	afterDelete, _, err := s.scanEvidence(task)
	if err != nil {
		t.Fatalf("scan after delete: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("scan after delete re-hashed %v, want none", calls)
	}
	if len(afterDelete.Files) != 1 || afterDelete.Files[0].Path != "scans/a.txt" {
		t.Fatalf("files after delete = %+v, want only scans/a.txt", afterDelete.Files)
	}
}

func TestEvidenceExportZipsManifestAndFiles(t *testing.T) {
	s, taskID, _, _ := evidenceExportServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/export", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	contents := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		contents[f.Name] = string(raw)
	}
	for _, name := range []string{"manifest.json", "activity.json", "files/scans/a.txt", "files/b.txt"} {
		if _, ok := contents[name]; !ok {
			t.Fatalf("zip missing %q (have %v)", name, contents)
		}
	}
	if contents["files/b.txt"] != "bravo" {
		t.Fatalf("files/b.txt = %q, want bravo", contents["files/b.txt"])
	}
	if !bytes.Contains([]byte(contents["manifest.json"]), []byte(taskID)) {
		t.Fatalf("manifest does not name task %q: %s", taskID, contents["manifest.json"])
	}
}

func TestEvidenceExportRefusesOversizedZip(t *testing.T) {
	s, taskID, _, _ := evidenceExportServer(t)
	orig := maxEvidenceZipBytes
	maxEvidenceZipBytes = 1
	t.Cleanup(func() { maxEvidenceZipBytes = orig })

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/export", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceExport(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d body=%s, want 413", rec.Code, rec.Body.String())
	}
}

func TestEvidenceExportSurfacesZipEntryFailure(t *testing.T) {
	s, taskID, _, _ := evidenceExportServer(t)
	orig := evidenceZipAddFile
	evidenceZipAddFile = func(*zip.Writer, evidenceZipFile) error { return os.ErrPermission }
	t.Cleanup(func() { evidenceZipAddFile = orig })

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/export", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceExport(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body=%s, want 500", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") == "application/zip" {
		t.Fatal("failed export must not start a ZIP response")
	}
}

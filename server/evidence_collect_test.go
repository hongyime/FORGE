package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopyIntoCollectorHashesAndStores(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(t.TempDir(), "dump.sql")
	payload := []byte("CREATE TABLE t(id int);")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, stored, err := copyIntoCollector(src, root)
	if err != nil {
		t.Fatalf("copyIntoCollector: %v", err)
	}
	want := sha256.Sum256(payload)
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("hash = %s, want %x", sum, want)
	}
	if !strings.HasPrefix(stored, sum[:12]+"-dump.sql") {
		t.Fatalf("stored = %q, want hash-prefixed name", stored)
	}
	got, err := os.ReadFile(filepath.Join(root, stored))
	if err != nil || string(got) != string(payload) {
		t.Fatalf("stored content mismatch: %q err=%v", got, err)
	}
}

func TestCopyIntoCollectorRejectsDirectory(t *testing.T) {
	root := t.TempDir()
	if _, _, err := copyIntoCollector(t.TempDir(), root); err == nil {
		t.Fatal("copying a directory should fail")
	}
}

func evidenceCollectServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	taskID := "task-evidence-collect"
	return &Server{m: &Manager{dir: dir, tasks: map[string]*Task{taskID: {ID: taskID}}}}, taskID
}

func collectEvidence(t *testing.T, s *Server, taskID string, paths ...string) *httptest.ResponseRecorder {
	t.Helper()
	files := make([]map[string]string, 0, len(paths))
	for _, path := range paths {
		files = append(files, map[string]string{"path": path})
	}
	body, err := json.Marshal(map[string]any{"files": files})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/evidence/collect", bytes.NewReader(body))
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceCollect(rec, req)
	return rec
}

func TestTaskEvidenceCollectRejectsFileCountBeforeCopying(t *testing.T) {
	s, taskID := evidenceCollectServer(t)
	orig := maxCollectedFiles
	maxCollectedFiles = 1
	t.Cleanup(func() { maxCollectedFiles = orig })
	srcDir := t.TempDir()
	first := filepath.Join(srcDir, "first.txt")
	second := filepath.Join(srcDir, "second.txt")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rec := collectEvidence(t, s, taskID, first, second)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d body=%s, want 413", rec.Code, rec.Body.String())
	}
	root := filepath.Join(s.m.dir, "tasks", taskID, "collected")
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("collector wrote before rejecting count quota: %v", err)
	}
}

func TestTaskEvidenceCollectRejectsCumulativeQuotaBeforeCopying(t *testing.T) {
	s, taskID := evidenceCollectServer(t)
	orig := maxCollectedTaskBytes
	maxCollectedTaskBytes = 3
	t.Cleanup(func() { maxCollectedTaskBytes = orig })
	srcDir := t.TempDir()
	first := filepath.Join(srcDir, "first.txt")
	second := filepath.Join(srcDir, "second.txt")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if rec := collectEvidence(t, s, taskID, first); rec.Code != http.StatusOK {
		t.Fatalf("first status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := collectEvidence(t, s, taskID, second); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("second status = %d body=%s, want 413", rec.Code, rec.Body.String())
	}
	files, bytes, err := collectorUsage(filepath.Join(s.m.dir, "tasks", taskID, "collected"))
	if err != nil || files != 1 || bytes != 2 {
		t.Fatalf("collector usage = %d files, %d bytes, %v; want 1 file, 2 bytes", files, bytes, err)
	}
}

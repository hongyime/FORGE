package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func evidenceFileServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	taskID := "task-evidence-file"
	if err := os.MkdirAll(filepath.Join(dir, "tasks", taskID, "scans"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "GET /login HTTP/1.1\nHost: example.com\n\nbob@example.com\n"
	if err := os.WriteFile(filepath.Join(dir, "tasks", taskID, "scans", "login.txt"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tasks", taskID, "scans", "page.html"), []byte("<script>alert(1)</script>"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: dir, tasks: map[string]*Task{taskID: {ID: taskID}}}
	return &Server{m: m}, taskID
}

func doEvidenceRequest(s *Server, taskID, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/file?path="+path, nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceFile(rec, req)
	return rec
}

func TestEvidenceFileServesBytes(t *testing.T) {
	s, taskID := evidenceFileServer(t)

	rec := doEvidenceRequest(s, taskID, "scans%2Flogin.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "GET /login HTTP/1.1") || !strings.Contains(body, "bob@example.com") {
		t.Fatalf("unexpected body: %q", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type = %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
}

func TestEvidenceFileBlocksTraversal(t *testing.T) {
	s, taskID := evidenceFileServer(t)
	cases := []string{
		"..%2F..%2Fetc%2Fpasswd",
		"%2E%2E%2Fscans%2Flogin.txt",
		"%2Fetc%2Fpasswd",
		"scans%2F..%2F..%2Fsecret.txt",
		"..%5C..%5Cwindows%5Cwin.ini",
		"",
	}
	for _, p := range cases {
		rec := doEvidenceRequest(s, taskID, p)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("path %q: status = %d, want 400", p, rec.Code)
		}
	}
}

func TestEvidenceFileUnknownPathIs404(t *testing.T) {
	s, taskID := evidenceFileServer(t)
	rec := doEvidenceRequest(s, taskID, "scans%2Fmissing.txt")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	rec = doEvidenceRequest(s, "no-such-task", "scans%2Flogin.txt")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task status = %d, want 404", rec.Code)
	}
}

func TestEvidenceFileForcesInertHTML(t *testing.T) {
	s, taskID := evidenceFileServer(t)
	rec := doEvidenceRequest(s, taskID, "scans%2Fpage.html")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("html evidence must be served as text, got %q", ct)
	}
}

func TestResolveEvidenceFileRejectsEscapes(t *testing.T) {
	root := t.TempDir()
	if _, err := resolveEvidenceFile(root, "../outside.txt"); err == nil {
		t.Fatal("expected traversal to be rejected")
	}
	if _, err := resolveEvidenceFile(root, "a/../../b"); err == nil {
		t.Fatal("expected nested traversal to be rejected")
	}
	got, err := resolveEvidenceFile(root, "a/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, root) {
		t.Fatalf("resolved outside root: %s", got)
	}
}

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
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
}

// GAP-6: a symlink inside the workspace must not reach /etc through the API.
func TestWorkspaceReadRejectsEscapingSymlink(t *testing.T) {
	dir := t.TempDir()
	symlinkOrSkip(t, "/etc", filepath.Join(dir, "link"))
	s := &Server{m: &Manager{dir: dir}}

	rec := httptest.NewRecorder()
	s.wsRead(rec, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=link/passwd", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

func TestEvidenceFileRejectsEscapingSymlink(t *testing.T) {
	root := t.TempDir()
	symlinkOrSkip(t, "/etc", filepath.Join(root, "link"))
	if _, err := resolveEvidenceFile(root, "link/passwd"); err == nil {
		t.Fatal("expected escaping symlink to be rejected")
	}
}

// GAP-6: the ZIP must exclude a symlink to a file outside the task dir instead
// of following it.
func TestEvidenceExportExcludesEscapingSymlink(t *testing.T) {
	dir := t.TempDir()
	taskID := "task-symlink"
	root := filepath.Join(dir, "tasks", taskID)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, "/etc/passwd", filepath.Join(root, "leak"))
	m := &Manager{dir: dir, tasks: map[string]*Task{taskID: {ID: taskID}}}
	s := &Server{m: m}

	task, _ := s.m.Task(taskID)
	man, files, err := s.scanEvidence(task)
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 1 || man.Files[0].Path != "ok.txt" {
		t.Fatalf("manifest = %+v, want only ok.txt", man.Files)
	}
	if len(files) != 1 {
		t.Fatalf("zip files = %d, want 1", len(files))
	}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/export", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskEvidenceExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == "files/leak" {
			t.Fatal("zip followed escaping symlink")
		}
		if f.Name == "files/ok.txt" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(rc)
			rc.Close()
			if string(raw) != "ok" {
				t.Fatalf("files/ok.txt = %q", raw)
			}
		}
	}
}

func TestSkillReadRejectsEscapingSymlink(t *testing.T) {
	skillDir := t.TempDir()
	skillPath := filepath.Join(skillDir, "web-recon")
	if err := os.MkdirAll(skillPath, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, "/etc", filepath.Join(skillPath, "link"))
	s := &Server{skillDir: skillDir}

	req := httptest.NewRequest(http.MethodGet, "/api/system/skills/web-recon/file?file=link/passwd", nil)
	req.SetPathValue("name", "web-recon")
	req.SetPathValue("file", "link/passwd")
	rec := httptest.NewRecorder()
	s.fsReadFile(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

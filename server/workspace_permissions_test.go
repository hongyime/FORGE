package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceWritesPrivateModes(t *testing.T) {
	dir := t.TempDir()
	s := &Server{m: &Manager{dir: dir}}
	body, err := json.Marshal(map[string]string{"path": "nested/secret.txt", "content": "secret"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.wsWrite(rec, httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("write status = %d: %s", rec.Code, rec.Body.String())
	}
	assertMode(t, filepath.Join(dir, "nested"), workspaceDirMode)
	assertMode(t, filepath.Join(dir, "nested", "secret.txt"), workspaceFileMode)
}

func TestSecureWorkspaceMigratesExistingArtifacts(t *testing.T) {
	dir := t.TempDir()
	legacyDir := filepath.Join(dir, "legacy")
	legacyFile := filepath.Join(legacyDir, "artifact.txt")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := secureWorkspace(dir); err != nil {
		t.Fatal(err)
	}
	assertMode(t, dir, workspaceDirMode)
	assertMode(t, legacyDir, workspaceDirMode)
	assertMode(t, legacyFile, workspaceFileMode)
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", path, got, want)
	}
}

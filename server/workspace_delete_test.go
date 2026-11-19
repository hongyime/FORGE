package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceDeleteRequiresConfirmationForDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "remove"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dir}, engine: NewEngine(nil), chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}

	rec := httptest.NewRecorder()
	s.wsDelete(rec, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path=remove", nil))
	if rec.Code != http.StatusBadRequest || wsErrBody(t, rec) != errWsDeleteConfirm {
		t.Fatalf("unconfirmed delete = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "remove")); err != nil {
		t.Fatalf("unconfirmed delete removed directory: %v", err)
	}

	rec = httptest.NewRecorder()
	s.wsDelete(rec, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path=remove&confirm=true", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmed delete = %d %s", rec.Code, rec.Body.String())
	}
}

func TestWorkspaceDeleteRejectsActiveTaskAndSessionDirectories(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{"tasks/7", "sessions/conv-8"} {
		if err := os.MkdirAll(filepath.Join(dir, path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	engine := NewEngine(nil)
	if !engine.beginTaskOperation("7") {
		t.Fatal("task operation should start")
	}
	defer engine.decInflight("7")
	s := &Server{
		m:          &Manager{dir: dir},
		engine:     engine,
		chatBusy:   map[string]bool{"conv-8": true},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	for _, path := range []string{"tasks/7", "sessions/conv-8"} {
		rec := httptest.NewRecorder()
		s.wsDelete(rec, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+path+"&confirm=true", nil))
		if rec.Code != http.StatusConflict || wsErrBody(t, rec) != errWsDeleteActive {
			t.Fatalf("active %s delete = %d %s", path, rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(dir, path)); err != nil {
			t.Fatalf("active %s was removed: %v", path, err)
		}
	}
}

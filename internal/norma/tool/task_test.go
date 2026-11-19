package tool

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewManagerPrivateTaskHierarchy(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	paths := []string{baseTaskDir(), filepath.Join(baseTaskDir(), "session"), filepath.Join(baseTaskDir(), "session", "tasks")}
	if err := os.MkdirAll(paths[len(paths)-1], 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	manager, err := NewManager("session")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("%s mode = %o, want 700", path, got)
		}
	}
}

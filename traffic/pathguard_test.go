package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

// GAP-6: filepath.Rel alone accepts an in-tree path whose parent symlink escapes.
func TestPathWithinRejectsEscapingSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if pathWithin(dir, filepath.Join(dir, "link", "passwd")) {
		t.Fatal("escaping symlink reported as within root")
	}
	if !pathWithin(dir, filepath.Join(dir, "missing.txt")) {
		t.Fatal("nonexistent in-tree path must stay accepted")
	}
	if !pathWithin(dir, dir) {
		t.Fatal("root must be within itself")
	}
	if pathWithin(dir, filepath.Dir(dir)) {
		t.Fatal("parent reported as within root")
	}
}

package agent

import (
	"os"
	"testing"
)

func TestEnsureRunDirIsPrivate(t *testing.T) {
	dir := ensureRunDir(t.TempDir(), 1, 2)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("mode = %o, want 700", got)
	}
}

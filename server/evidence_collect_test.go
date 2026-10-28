package server

import (
	"crypto/sha256"
	"encoding/hex"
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

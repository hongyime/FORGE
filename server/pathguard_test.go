package server

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pathGuardWrite(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pathGuardAllowVariants() map[string]func(rune) bool {
	return map[string]func(rune) bool{
		"nil":        nil,
		"permissive": func(rune) bool { return true },
		"skill":      skillPathRune,
	}
}

// TestPathGuardSymlinkEscape proves os.Root refuses a symlink that leaves the
// root, for every allowlist variant, instead of relying on string math.
func TestPathGuardSymlinkEscape(t *testing.T) {
	for name, allow := range pathGuardAllowVariants() {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			outside := t.TempDir()
			pathGuardWrite(t, filepath.Join(outside, "secret.txt"), "secret")
			if err := os.Symlink(outside, filepath.Join(root, "escape-dir")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "escape-file")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, "missing"), filepath.Join(root, "escape-dangling")); err != nil {
				t.Fatal(err)
			}

			for _, rel := range []string{"escape-dir/secret.txt", "escape-file", "escape-dangling"} {
				if _, err := confined(root, rel, allow); err == nil {
					t.Fatalf("confined(%q) accepted an escaping symlink", rel)
				}
				if f, err := rootOpen(root, rel); err == nil {
					f.Close()
					t.Fatalf("rootOpen(%q) followed an escaping symlink", rel)
				}
			}
		})
	}
}

// TestPathGuardSymlinkInsideRoot keeps legitimate in-tree symlinks working.
func TestPathGuardSymlinkInsideRoot(t *testing.T) {
	root := t.TempDir()
	pathGuardWrite(t, filepath.Join(root, "target", "file.txt"), "inside")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "target"), filepath.Join(root, "sub", "dir-link")); err != nil {
		t.Fatal(err)
	}

	for name, allow := range pathGuardAllowVariants() {
		t.Run(name, func(t *testing.T) {
			abs, err := confined(root, "sub/dir-link/file.txt", allow)
			if err != nil {
				t.Fatalf("in-root symlink rejected: %v", err)
			}
			want := filepath.Join(root, "sub", "dir-link", "file.txt")
			if abs != want {
				t.Fatalf("abs = %q, want %q", abs, want)
			}
			f, err := rootOpen(root, "sub/dir-link/file.txt")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			buf, err := io.ReadAll(f)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf) != "inside" {
				t.Fatalf("read %q, want %q", buf, "inside")
			}
		})
	}
}

func TestPathGuardLegitNestedPath(t *testing.T) {
	root := t.TempDir()
	pathGuardWrite(t, filepath.Join(root, "a", "b", "file.txt"), "nested")

	abs, err := confined(root, "a/b/file.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if abs != filepath.Join(root, "a", "b", "file.txt") {
		t.Fatalf("abs = %q", abs)
	}
	info, err := rootStat(root, "a/b/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(len("nested")) {
		t.Fatalf("size = %d", info.Size())
	}
	if abs, err := confined(root, "", nil); err != nil || abs != root {
		t.Fatalf("empty path: abs=%q err=%v", abs, err)
	}
}

func TestPathGuardRejectsInvalidPaths(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		"..",
		"../x",
		"a/../b",
		"a/../../b",
		"/etc/passwd",
		`\etc\passwd`,
		"a\\b",
		"\x00",
		"a\x00b",
	} {
		if _, err := confined(root, rel, nil); err == nil {
			t.Fatalf("confined(%q) accepted an invalid path", rel)
		}
	}
}

// TestPathGuardAllowBeforeNormalization shows the rune allowlist sees the raw
// input, so normalization cannot smuggle a blocked rune through.
func TestPathGuardAllowBeforeNormalization(t *testing.T) {
	root := t.TempDir()
	noPercent := func(r rune) bool { return r != '%' }
	if _, err := confined(root, "a%2fb", noPercent); err == nil {
		t.Fatal("allowlist was not applied before normalization")
	}
	if _, err := confined(root, "a%2fb", nil); err != nil {
		t.Fatalf("nil allowlist should accept %%: %v", err)
	}
}

func TestPathGuardRootWalk(t *testing.T) {
	root := t.TempDir()
	pathGuardWrite(t, filepath.Join(root, "a", "b", "file.txt"), "x")
	outside := t.TempDir()
	pathGuardWrite(t, filepath.Join(outside, "secret.txt"), "secret")
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	var seen []string
	if err := rootWalk(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		seen = append(seen, p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(seen, ",")
	if !strings.Contains(joined, "a/b/file.txt") {
		t.Fatalf("walk missed nested file: %v", seen)
	}
	if strings.Contains(joined, "escape/secret.txt") {
		t.Fatalf("walk followed escaping symlink: %v", seen)
	}
}

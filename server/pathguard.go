package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// confined maps a client-supplied relative path to an absolute path inside root.
//
// The lexical checks run in this order: backslash/NUL, the caller's rune
// allowlist (nil means every rune is allowed), trimming, absolute-path and ".."
// segment rejection, then slash-only normalization. The result is resolved
// through os.Root, which refuses any component (including a symlink) that leaves
// the tree, so escaping symlinks are stopped by the OS rather than by string
// math.
//
// An empty path names the root itself. A path that does not exist yet is
// accepted so callers can create it; existing paths are verified through the
// root. Use rootOpen/rootStat to access the result so the OS re-checks at the
// point of use.
func confined(root, rel string, allow func(rune) bool) (string, error) {
	if strings.ContainsAny(rel, "\\\x00") {
		return "", fmt.Errorf("invalid path: backslash or NUL")
	}
	if allow != nil {
		for _, r := range rel {
			if !allow(r) {
				return "", fmt.Errorf("invalid path: illegal character %q", r)
			}
		}
	}
	rel = strings.TrimSpace(rel)
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("invalid path: must be relative")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid path: '..' segment not allowed")
		}
	}

	clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if clean == "." {
		clean = ""
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("invalid root: %w", err)
	}
	abs := absRoot
	if clean != "" {
		abs = filepath.Join(absRoot, filepath.FromSlash(clean))
	}

	name := clean
	if name == "" {
		name = "."
	}
	r, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", err
	}
	defer r.Close() //nolint:errcheck
	if _, err := r.Stat(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return abs, nil
}

// rootOpen opens rel for reading through an os.Root rooted at root, so a
// symlink that escapes the tree is refused by the OS.
func rootOpen(root, rel string) (*os.File, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close() //nolint:errcheck
	return r.Open(rel)
}

// rootStat stats rel through an os.Root rooted at root.
func rootStat(root, rel string) (os.FileInfo, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close() //nolint:errcheck
	return r.Stat(rel)
}

// rootWalk walks every entry under root via os.Root.FS(), reporting paths
// relative to root with "." for the root itself. Symlinks are not followed.
func rootWalk(root string, fn fs.WalkDirFunc) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close() //nolint:errcheck
	return fs.WalkDir(r.FS(), ".", fn)
}

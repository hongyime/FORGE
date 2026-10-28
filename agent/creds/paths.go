package creds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxFileBytes = 1 << 20
	maxTreeFiles = 400
	maxTreeBytes = 8 << 20
	maxTreeDepth = 5
)

var errPathRejected = errors.New("creds: path rejected")

type walkBudget struct {
	files int
	bytes int64
}

func (c *collector) walkTree(ctx context.Context, rel, kind, provider string, want func(string) bool) {
	root, err := safeJoin(c.home, rel)
	if err != nil {
		c.noteFailure(rel, err)
		return
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return
	}
	budget := &walkBudget{files: maxTreeFiles, bytes: maxTreeBytes}
	c.walkDir(ctx, root, rel, 0, budget, kind, provider, want)
}

func (c *collector) walkDir(ctx context.Context, dir, sourceDir string, depth int, budget *walkBudget, kind, provider string, want func(string) bool) {
	if depth > maxTreeDepth || budget.files <= 0 || budget.bytes <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.noteFailure(sourceDir, err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil || budget.files <= 0 || budget.bytes <= 0 {
			return
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		source := sourceDir + "/" + name
		if entry.IsDir() {
			if skipDir(name) {
				continue
			}
			c.walkDir(ctx, filepath.Join(dir, name), source, depth+1, budget, kind, provider, want)
			continue
		}
		if want != nil && !want(name) {
			continue
		}
		if !allowedTreeFile(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
			continue
		}
		budget.files--
		budget.bytes -= info.Size()
		data, err := readBounded(filepath.Join(dir, name))
		if err != nil {
			c.noteFailure(source, err)
			continue
		}
		c.parseContent(source, name, kind, provider, data)
	}
}

// safeJoin resolves a home-relative path while refusing symlinked components,
// so a planted link can never redirect a read outside the declared source.
func safeJoin(home, rel string) (string, error) {
	cur := home
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." || part == ".." {
			return "", errPathRejected
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errPathRejected
		}
	}
	return cur, nil
}

func (c *collector) noteFailure(source string, err error) {
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, errPathRejected):
		return
	case errors.Is(err, fs.ErrPermission):
		c.errs = append(c.errs, source+": permission denied")
	default:
		c.errs = append(c.errs, source+": read failed")
	}
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFileBytes))
}

var textExt = map[string]bool{
	".json": true, ".jsonl": true, ".toml": true, ".yaml": true, ".yml": true,
	".env": true, ".ini": true, ".conf": true, ".cfg": true, ".txt": true,
	".netrc": true, ".npmrc": true, ".pypirc": true, ".properties": true,
	".sh": true, ".zsh": true, ".bash": true, ".ps1": true,
}

var textNames = map[string]bool{
	".env": true, ".env.local": true, ".netrc": true, ".npmrc": true,
	".pypirc": true, ".credentials": true, "credentials": true,
	"config": true, "auth.json": true, "hosts.yml": true,
	"settings.json": true, "settings.local.json": true, ".claude.json": true,
}

func allowedTreeFile(name string) bool {
	low := strings.ToLower(name)
	if textNames[low] {
		return true
	}
	return textExt[filepath.Ext(low)]
}

var skippedDirs = map[string]bool{
	"node_modules": true, ".git": true, "cache": true, "caches": true,
	"logs": true, "sessions": true, "projects": true, "todos": true,
	"statsig": true, "shell-snapshots": true, "file-history": true,
	"plugins": true, "marketplaces": true, "history": true,
}

func skipDir(name string) bool {
	return skippedDirs[strings.ToLower(name)]
}

func looksText(data []byte) bool {
	n := len(data)
	if n > 512 {
		n = 512
	}
	return !bytes.ContainsRune(data[:n], 0)
}

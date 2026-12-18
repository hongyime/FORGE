package cli

import (
	"os"
	"path/filepath"
	"strings"
)

var writableWatchEnv = []string{
	"CODEX_HOME",
	"XDG_DATA_HOME",
	"XDG_CONFIG_HOME",
	"HOME",
}

// ensureWritableRuntime inspects the environment for runtime directories that
// must be writable by the running CLI process (e.g. CODEX_HOME or XDG_DATA_HOME
// mounted read-only by container orchestration). If a configured directory is
// not writable, it creates an isolated writable mirror inside turnDir and
// symlinks the read-only contents, except SQLite databases which need writable
// per-turn copies, rewriting the environment variable for this turn.
func ensureWritableRuntime(turnDir string, env []string) []string {
	if turnDir == "" || len(env) == 0 {
		return env
	}
	out := append([]string{}, env...)
	for _, key := range writableWatchEnv {
		prefix := key + "="
		for i, kv := range out {
			if !strings.HasPrefix(kv, prefix) {
				continue
			}
			srcDir := strings.TrimPrefix(kv, prefix)
			if strings.TrimSpace(srcDir) == "" {
				continue
			}
			st, err := os.Stat(srcDir)
			if err != nil || !st.IsDir() {
				continue // directory does not exist; cannot mirror it
			}
			if isDirWritable(srcDir) {
				continue
			}
			// Directory is not writable. Create a mirror inside turnDir.
			mirrorDir := filepath.Join(turnDir, "runtime-"+strings.ToLower(key))
			if err := os.MkdirAll(mirrorDir, 0o700); err != nil {
				continue
			}
			_ = mirrorDirContents(srcDir, mirrorDir)
			out[i] = prefix + mirrorDir
		}
	}
	return out
}

func isDirWritable(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	if st.Mode().Perm()&0o222 == 0 {
		return false
	}
	f, err := os.CreateTemp(dir, ".forge-write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// isSQLiteFile matches a database and its -wal/-shm/-journal sidecars: a
// symlinked sidecar would point at the read-only source and break the CLI.
func isSQLiteFile(name string) bool {
	return strings.Contains(name, ".sqlite3")
}

func mirrorDirContents(srcDir, dstDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(srcDir, entry.Name())
		dstPath := filepath.Join(dstDir, entry.Name())
		_ = os.Remove(dstPath)
		if entry.IsDir() {
			if err := os.MkdirAll(dstPath, 0o700); err != nil {
				continue
			}
			_ = mirrorDirContents(srcPath, dstPath)
		} else if isSQLiteFile(entry.Name()) {
			data, err := os.ReadFile(srcPath)
			if err != nil {
				continue
			}
			_ = os.WriteFile(dstPath, data, 0o600)
		} else {
			_ = os.Symlink(srcPath, dstPath)
		}
	}
	return nil
}

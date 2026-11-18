package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureWritableRuntime(t *testing.T) {
	tempBase := t.TempDir()
	readOnlyDir := filepath.Join(tempBase, "ro-dir")
	if err := os.MkdirAll(readOnlyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(readOnlyDir, "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"token":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make readOnlyDir unwriteable
	if err := os.Chmod(readOnlyDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Chmod(readOnlyDir, 0o755)
	}()

	turnDir := filepath.Join(tempBase, "turn-1")
	if err := os.MkdirAll(turnDir, 0o755); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"PATH=/usr/bin",
		"CODEX_HOME=" + readOnlyDir,
	}

	newEnv := ensureWritableRuntime(turnDir, env)
	var newCodexHome string
	for _, kv := range newEnv {
		if len(kv) > 11 && kv[:11] == "CODEX_HOME=" {
			newCodexHome = kv[11:]
		}
	}

	if newCodexHome == "" || newCodexHome == readOnlyDir {
		t.Fatalf("expected CODEX_HOME to be rewritten to writable mirror, got %q", newCodexHome)
	}

	// Verify mirrored auth.json exists and can be read
	mirroredAuth := filepath.Join(newCodexHome, "auth.json")
	data, err := os.ReadFile(mirroredAuth)
	if err != nil {
		t.Fatalf("failed to read mirrored auth: %v", err)
	}
	if string(data) != `{"token":"secret"}` {
		t.Fatalf("mirrored auth content mismatch: %s", string(data))
	}

	// Verify mirrored dir is writable
	probeFile := filepath.Join(newCodexHome, "test.txt")
	if err := os.WriteFile(probeFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("mirrored dir not writable: %v", err)
	}
}

func TestEnsureWritableRuntimeMirrorsOpencodeDataHome(t *testing.T) {
	tempBase := t.TempDir()
	readOnlyDir := filepath.Join(tempBase, "opencode")
	if err := os.MkdirAll(filepath.Join(readOnlyDir, "opencode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(readOnlyDir, "opencode", "auth.json"), []byte(`{"tokens":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readOnlyDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(readOnlyDir, 0o755) }()

	turnDir := filepath.Join(tempBase, "turn")
	if err := os.MkdirAll(turnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := ensureWritableRuntime(turnDir, []string{"XDG_DATA_HOME=" + readOnlyDir})
	if env[0] == "XDG_DATA_HOME="+readOnlyDir {
		t.Fatal("opencode data home was not mirrored")
	}
	if err := os.WriteFile(filepath.Join(strings.TrimPrefix(env[0], "XDG_DATA_HOME="), "repos"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("mirrored opencode data home is not writable: %v", err)
	}
}

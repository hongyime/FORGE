package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartScriptPreservesExplicitInsecureHTTPSetting(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(root, "start.sh"))
	cmd.Dir = root
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"FORGE_BIN=/usr/bin/env",
		"FORGE_BIND=127.0.0.1",
		"FORGE_ALLOW_INSECURE_HTTP=0",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("start.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "FORGE_ALLOW_INSECURE_HTTP=0\n") {
		t.Fatalf("start.sh changed the explicit setting:\n%s", out)
	}
}

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunADToolHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runADTool(ctx, "sh", "-c", ":"); err == nil {
		t.Fatal("cancelled context started a command")
	}
}

func TestWebshellGenerateWritesOutputPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shell.php")
	if _, err := webshellGenerate(&WebshellRequest{Format: "php", OutputPath: path}, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != webshellTemplates["php"]["minimal"] {
		t.Fatalf("file contents = %q", data)
	}
}

func TestJSPTemplatesDoNotBlockRequestThread(t *testing.T) {
	if !strings.Contains(jspImplantTemplates["reverse_shell"], "sis.read") {
		t.Fatal("reverse shell does not forward socket input to the process")
	}
	if strings.Contains(jspImplantTemplates["beacon"], "while(true)") {
		t.Fatal("beacon must make one bounded callback per request")
	}
}

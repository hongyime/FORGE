package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceAuditMemoRecordsNoGo(t *testing.T) {
	memo, err := os.ReadFile(filepath.Join("..", "docs", "source-audit.md"))
	if err != nil {
		t.Fatalf("source-audit memo missing: %v", err)
	}
	text := string(memo)
	if !strings.Contains(text, "NO-GO") || !strings.Contains(text, "Re-evaluate when") {
		t.Fatalf("memo does not record the NO-GO decision:\n%s", text)
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"source_audit"`) {
			t.Fatalf("%s registers a source_audit tool despite the NO-GO", name)
		}
	}
}

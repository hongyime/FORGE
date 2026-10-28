package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestDecodePlaywrightEval(t *testing.T) {
	raw := []byte("### Result\n\"<html><body>ok</body></html>\"\n### Ran Playwright code\n```js\n...\n```")
	got := string(decodePlaywrightEval(raw))
	if got != "<html><body>ok</body></html>" {
		t.Fatalf("decoded = %q", got)
	}
}

func TestCaptureWebEvidenceReal(t *testing.T) {
	cli := os.Getenv("FORGE_PLAYWRIGHT_CLI")
	if cli == "" {
		t.Skip("set FORGE_PLAYWRIGHT_CLI to run the real browser capture")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body><h1>capture-ok</h1></body></html>")
	})}
	go srv.Serve(ln)
	defer srv.Close()

	dir := t.TempDir()
	target := "http://" + ln.Addr().String() + "/"
	files, err := captureWebEvidence(context.Background(), cli, "forge-capture-test", target, dir)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if len(files) < 2 {
		t.Fatalf("captured %d files, want screenshot + html", len(files))
	}
	var pngOK, htmlOK bool
	for _, f := range files {
		data, err := os.ReadFile(dir + string(os.PathSeparator) + f.Stored)
		if err != nil {
			t.Fatalf("read %s: %v", f.Stored, err)
		}
		if strings.HasSuffix(f.Stored, ".png") && len(data) > 8 && string(data[:4]) == "\x89PNG" {
			pngOK = true
		}
		if strings.HasSuffix(f.Stored, ".html") && strings.Contains(string(data), "capture-ok") {
			htmlOK = true
		}
	}
	if !pngOK {
		t.Fatal("no valid PNG screenshot")
	}
	if !htmlOK {
		t.Fatal("html capture missing the page marker")
	}
}

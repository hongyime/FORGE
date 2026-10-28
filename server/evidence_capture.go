package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"forge/config"
	"forge/db"
)

var playwrightLookPath = exec.LookPath

func (s *Server) taskEvidenceCapture(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target, err := validateCaptureURL(body.URL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cli, err := findPlaywrightCLI()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "playwright-cli not found; run the server in the forge image or set FORGE_PLAYWRIGHT_CLI")
		return
	}
	root := filepath.Join(s.m.dir, "tasks", t.ID, "web")
	if err := os.MkdirAll(root, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "capture directory unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	files, err := captureWebEvidence(ctx, cli, "forge-"+t.ID, target, root)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "capture failed: "+err.Error())
		return
	}
	meta, _ := json.Marshal(map[string]any{"url": target, "files": len(files)})
	if t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{
			Worker: "guard", Kind: "tool", Tool: "playwright-cli",
			Summary:  "Captured web evidence (screenshot + HTML)",
			Metadata: meta,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": target, "files": files})
}

// decodePlaywrightEval unwraps the CLI's markdown result ("### Result" followed
// by a JSON-quoted string) into the raw HTML.
func decodePlaywrightEval(out []byte) []byte {
	s := strings.TrimSpace(string(out))
	if i := strings.Index(s, "### Result"); i >= 0 {
		s = strings.TrimSpace(s[i+len("### Result"):])
	}
	if j := strings.Index(s, "### Ran Playwright"); j >= 0 {
		s = strings.TrimSpace(s[:j])
	}
	var decoded string
	if err := json.Unmarshal([]byte(s), &decoded); err == nil {
		return []byte(decoded)
	}
	return []byte(s)
}
func validateCaptureURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("only http/https targets can be captured")
	}
	return u.String(), nil
}

func findPlaywrightCLI() (string, error) {
	if p := strings.TrimSpace(os.Getenv("FORGE_PLAYWRIGHT_CLI")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if p, err := playwrightLookPath("playwright-cli"); err == nil {
		return p, nil
	}
	base := config.BaseDir()
	for _, cand := range []string{
		filepath.Join(base, "web", "node_modules", ".bin", "playwright-cli"),
		filepath.Join(base, "web", "node_modules", ".bin", "playwright-cli.cmd"),
	} {
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("not found")
}

func captureWebEvidence(ctx context.Context, cli, session, target, dir string) ([]collectedEvidence, error) {
	run := func(args ...string) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, cli, append([]string{"-s=" + session}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return out, nil
	}
	if _, err := run("open", "--browser", "chromium", target); err != nil {
		return nil, fmt.Errorf("open failed: %w", err)
	}
	time.Sleep(600 * time.Millisecond)
	defer func() { _, _ = run("close") }()
	shot := filepath.Join(dir, fmt.Sprintf("shot-%d.png", time.Now().UnixNano()))
	if _, err := run("screenshot", "--filename", shot); err != nil {
		time.Sleep(600 * time.Millisecond)
		if _, retryErr := run("screenshot", "--filename", shot); retryErr != nil {
			return nil, fmt.Errorf("screenshot failed: %w", retryErr)
		}
	}
	rawHTML, err := run("eval", "document.documentElement.outerHTML")
	if err != nil {
		return nil, fmt.Errorf("html capture failed")
	}
	html := decodePlaywrightEval(rawHTML)
	htmlPath := filepath.Join(dir, fmt.Sprintf("page-%d.html", time.Now().UnixNano()))
	if err := os.WriteFile(htmlPath, html, 0o600); err != nil {
		return nil, fmt.Errorf("html write failed")
	}
	var out []collectedEvidence
	for _, p := range []string{shot, htmlPath} {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		sum, err := fileSHA256(p)
		if err != nil {
			continue
		}
		out = append(out, collectedEvidence{Source: target, Stored: filepath.Base(p), Size: info.Size(), SHA256: sum})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no artifacts produced")
	}
	return out, nil
}

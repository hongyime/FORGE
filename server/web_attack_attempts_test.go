package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// localBash runs a recipe's bash steps on this host with a prepared environment.
type localBash struct{ env []string }

func (l localBash) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	if tool != "bash" {
		return "", nil
	}
	cmd, _ := params["command"].(string)
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Env = l.env
	out, err := c.CombinedOutput()
	return string(out), err
}

// webFakeTool writes an executable stub into dir and returns an env whose PATH
// reaches it.
func webFakeTool(t *testing.T, dir, name, body string, extra map[string]string) []string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func webReadLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func webFlagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// TestSQLiCheckCapsRecordedParameters proves the generated sqlmap command keeps
// only the first two recorded parameters and carries every per-parameter bound.
// The tool seam is a fake sqlmap that records its argv; no network is touched.
func TestSQLiCheckCapsRecordedParameters(t *testing.T) {
	r := webAttackRecipe(t, loadWebAttackRecipes(t), "sqli-check")
	argsFile := filepath.Join(t.TempDir(), "sqlmap-args")
	env := webFakeTool(t, t.TempDir(), "sqlmap", `printf '%s\n' "$@" > "$FORGE_FAKE_ARGS"`, map[string]string{"FORGE_FAKE_ARGS": argsFile})

	res, err := recipes.Run(context.Background(), localBash{env: env}, r, map[string]any{
		"url":     "https://target.example/app?q=1&id=2&page=3&debug=4",
		"task_id": "fixture",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Handoff {
		t.Fatal("recipe did not hand off after the bounded sqlmap run")
	}
	args := webReadLines(t, argsFile)
	t.Logf("sqlmap argv: %s", strings.Join(args, " "))
	target := webFlagValue(args, "-u")
	if !strings.Contains(target, "q=1&id=2") {
		t.Errorf("sqlmap target %q lost the first two recorded parameters", target)
	}
	if strings.Contains(target, "page=3") || strings.Contains(target, "debug=4") {
		t.Errorf("sqlmap target %q exceeded the two-parameter cap", target)
	}
	for _, bound := range []string{"--batch", "--level 1", "--risk 1", "--threads 1", "--timeout 10", "--retries 0", "--technique=BEU"} {
		if !strings.Contains(strings.Join(args, " "), bound) {
			t.Errorf("sqlmap argv is missing bound %q: %v", bound, args)
		}
	}
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"--crawl", "--forms", "--level 2", "--risk 2", "--dump"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("sqlmap argv contains forbidden %q", forbidden)
		}
	}
	if out := res.Steps[1].Output; !strings.Contains(out, "sqlmap_recorded_params=2") {
		t.Errorf("step output does not report the 2-parameter cap: %q", out)
	}

	// A URL without a query string must not reach sqlmap at all.
	noParamArgs := filepath.Join(t.TempDir(), "sqlmap-args-empty")
	noParamEnv := webFakeTool(t, t.TempDir(), "sqlmap", `printf '%s\n' "$@" > "$FORGE_FAKE_ARGS"`, map[string]string{"FORGE_FAKE_ARGS": noParamArgs})
	res, err = recipes.Run(context.Background(), localBash{env: noParamEnv}, r, map[string]any{
		"url": "https://target.example/app", "task_id": "fixture",
	})
	if err != nil {
		t.Fatalf("Run without parameters: %v", err)
	}
	if _, statErr := os.Stat(noParamArgs); statErr == nil {
		t.Fatal("sqlmap ran against a URL with no recorded parameters")
	}
	if out := res.Steps[1].Output; !strings.Contains(out, "sqlmap_skipped=no-recorded-parameters") {
		t.Errorf("no-parameter run did not skip cleanly: %q", out)
	}
}

// TestDefaultCredSprayThrottle proves the hydra invocation is lockout-aware:
// one thread, inter-connection and inter-attempt delays, stop-on-success, the
// fixed 8-entry list, and the form/failure markers. A fake hydra records argv
// and copies the credential file before the recipe removes it.
func TestDefaultCredSprayThrottle(t *testing.T) {
	r := webAttackRecipe(t, loadWebAttackRecipes(t), "default-cred-spray")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "hydra-args")
	credsFile := filepath.Join(dir, "hydra-creds")
	env := webFakeTool(t, dir, "hydra", `prev=""
for a in "$@"; do
  if [ "$prev" = "-C" ]; then cp "$a" "$FORGE_FAKE_CREDS"; fi
  if [ "$prev" = "-o" ]; then echo "[80][http-post-form] host: portal.example login: admin password: admin" > "$a"; fi
  prev="$a"
done
printf '%s\n' "$@" > "$FORGE_FAKE_ARGS"`, map[string]string{"FORGE_FAKE_ARGS": argsFile, "FORGE_FAKE_CREDS": credsFile})
	env = append(env, webFakeTool(t, dir, "curl", `out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
html='<html><form method="post" action="/login"><input type="password" name="password"></form></html>'
if [ -n "$out" ]; then printf '%s' "$html" > "$out"; else printf '%s' "$html"; fi`, nil)[1:]...)

	res, err := recipes.Run(context.Background(), localBash{env: env}, r, map[string]any{
		"url": "https://portal.example", "host": "portal.example", "login_path": "/login",
		"user_field": "username", "pass_field": "password", "fail_marker": "Invalid", "task_id": "fixture",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Handoff {
		t.Fatal("recipe did not hand off after the spray")
	}
	args := webReadLines(t, argsFile)
	t.Logf("hydra argv: %s", strings.Join(args, " "))
	if got := webFlagValue(args, "-t"); got != "1" {
		t.Errorf("hydra -t = %q, want 1 (bounded threads)", got)
	}
	for _, flag := range []string{"-W", "-c"} {
		if got := webFlagValue(args, flag); got != "3" {
			t.Errorf("hydra %s = %q, want 3 (inter-attempt delay)", flag, got)
		}
	}
	if !strings.Contains(strings.Join(args, " "), "-f") {
		t.Error("hydra must stop on the first success")
	}
	form := webFlagValue(args, "http-post-form")
	if !strings.Contains(form, "username=^USER^") || !strings.Contains(form, "password=^PASS^") || !strings.Contains(form, "F=Invalid") {
		t.Errorf("hydra form spec is incomplete: %q", form)
	}
	creds := webReadLines(t, credsFile)
	if len(creds) != 8 {
		t.Errorf("default credential list has %d entries, want 8", len(creds))
	}
	if !strings.Contains(strings.Join(creds, "\n"), "admin:admin") {
		t.Errorf("default credential list missing admin:admin: %v", creds)
	}
	out := ""
	for _, step := range res.Steps {
		out += step.Output
	}
	if !strings.Contains(out, "credspray_hits=1") || !strings.Contains(out, "login: admin") {
		t.Errorf("spray did not report the masked hit: %q", out)
	}
	if strings.Contains(out, "admin:admin") || strings.Contains(out, "password: admin") {
		t.Errorf("spray printed a raw credential: %q", out)
	}
}

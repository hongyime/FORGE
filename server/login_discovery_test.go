package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
)

func TestParseDiscoveredLogin(t *testing.T) {
	dl, ok := parseDiscoveredLogin("noise\nlogin_discovered path=/admin user_field=uid pass_field=pw method=post\nmore")
	if !ok || dl.Path != "/admin" || dl.UserField != "uid" || dl.PassField != "pw" || dl.Method != "post" {
		t.Fatalf("parse = %+v ok=%v", dl, ok)
	}
	for _, bad := range []string{
		"login_discovered_skipped=csrf-token-present",
		"login_discovered_skipped=no-login-form",
		"login_discovered path=admin user_field=u pass_field=p method=post",
		`login_discovered path=/login user_field=u"bad pass_field=p method=post`,
		"no login line at all",
		"",
	} {
		if _, ok := parseDiscoveredLogin(bad); ok {
			t.Errorf("parseDiscoveredLogin(%q) = ok, want not found", bad)
		}
	}
}

func TestApplyDiscoveredLoginVarsFromFacts(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"output": "login_discovered path=/login user_field=username pass_field=password method=post",
	})
	facts := []*db.Node{{Payload: json.RawMessage(payload)}}
	vars := map[string]any{}
	if !applyDiscoveredLoginVars(vars, facts) {
		t.Fatal("applyDiscoveredLoginVars = false, want true")
	}
	if vars["login_path"] != "/login" || vars["user_field"] != "username" ||
		vars["pass_field"] != "password" || vars["fail_marker"] != loginFailMarker {
		t.Fatalf("vars = %v", vars)
	}
	vars = map[string]any{}
	if applyDiscoveredLoginVars(vars, nil) {
		t.Fatal("applyDiscoveredLoginVars(nil facts) = true, want false")
	}
	if len(vars) != 0 {
		t.Fatalf("vars touched without discovery: %v", vars)
	}
}

func loginDiscoverRecipe(t *testing.T) recipes.Recipe {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "web-discovery-recipes")
	if err != nil {
		t.Fatalf("load web-discovery-recipes: %v", err)
	}
	for _, rec := range set.Recipes() {
		if rec.ID == typedLoginDiscoverRecipe {
			return rec
		}
	}
	t.Fatalf("recipe %q not found in web-discovery-recipes", typedLoginDiscoverRecipe)
	return recipes.Recipe{}
}

func runLoginDiscover(t *testing.T, html string) string {
	t.Helper()
	dir := t.TempDir()
	env := webFakeTool(t, dir, "curl", `out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
html='`+html+`'
if [ -n "$out" ]; then printf '%s' "$html" > "$out"; else printf '%s' "$html"; fi`, nil)
	res, err := recipes.Run(context.Background(), localBash{env: env}, loginDiscoverRecipe(t), map[string]any{
		"url": "https://portal.example", "task_id": "fixture",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var sb strings.Builder
	for _, step := range res.Steps {
		sb.WriteString(step.Output)
	}
	return sb.String()
}

func TestLoginSurfaceDiscoverRecipe(t *testing.T) {
	out := runLoginDiscover(t, `<html><form method="post" action="/login"><input type="text" name="username"><input type="password" name="password"></form></html>`)
	dl, ok := acceptDiscovered(out)
	if !ok {
		t.Fatalf("no login_discovered parsed from %q", out)
	}
	if dl.Path != "/login" || dl.UserField != "username" || dl.PassField != "password" {
		t.Fatalf("discovered = %+v", dl)
	}

	out = runLoginDiscover(t, `<html><form method="post" action="/login"><input type="hidden" name="csrf_token" value="x"><input type="text" name="username"><input type="password" name="password"></form></html>`)
	if strings.Contains(out, "login_discovered path=") {
		t.Fatalf("CSRF form must not be discovered for spraying: %q", out)
	}
	if !strings.Contains(out, "login_discovered_skipped=csrf-token-present") {
		t.Fatalf("CSRF skip line missing: %q", out)
	}
}

func acceptDiscovered(output string) (discoveredLogin, bool) {
	return parseDiscoveredLogin(output)
}

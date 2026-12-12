package server

import (
	"encoding/json"
	"regexp"
	"strings"

	"forge/db"
)

// typedLoginDiscoverRecipe is the web-discovery pack recipe the enumerate
// phases run to find a login form. Its step prints one
// "login_discovered path=... user_field=... pass_field=... method=..." line, which
// recordTypedRecipeStep stores in the fact payload output. The exploit phase
// reads that fact back (discoveredLoginFromFacts) and supplies the vars the
// default-cred-spray recipe needs, so the spray is discovery-fed instead of
// probing for a form itself.
const typedLoginDiscoverRecipe = "login-surface-discover"

// loginFailMarker is the hydra failure substring fed to default-cred-spray: a
// failed login re-renders the form, so the password input reappears. It
// matches the marker the self-contained web-login-brute recipe uses.
const loginFailMarker = `type="password"`

// discoveredLogin is one login surface the enumerate probe found.
type discoveredLogin struct {
	Path      string
	UserField string
	PassField string
	Method    string
}

var loginFieldRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)

// parseDiscoveredLogin extracts the login_discovered line from a recipe
// step output. It returns false for skips (login_discovered_skipped=...),
// absent lines, and malformed values; a bad line never feeds the spray.
func parseDiscoveredLogin(output string) (discoveredLogin, bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "login_discovered path=") {
			continue
		}
		var dl discoveredLogin
		for _, tok := range strings.Fields(line) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "path":
				dl.Path = v
			case "user_field":
				dl.UserField = v
			case "pass_field":
				dl.PassField = v
			case "method":
				dl.Method = v
			}
		}
		if !strings.HasPrefix(dl.Path, "/") || strings.ContainsAny(dl.Path, " \t\"'") ||
			!loginFieldRE.MatchString(dl.UserField) || !loginFieldRE.MatchString(dl.PassField) {
			return discoveredLogin{}, false
		}
		return dl, true
	}
	return discoveredLogin{}, false
}

// discoveredLoginFromFacts returns the first login surface recorded in the
// task facts, scanning the step-output text the enumerate probe stored.
func discoveredLoginFromFacts(facts []*db.Node) (discoveredLogin, bool) {
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if out, ok := payload["output"].(string); ok {
			if dl, found := parseDiscoveredLogin(out); found {
				return dl, true
			}
		}
	}
	return discoveredLogin{}, false
}

// applyDiscoveredLoginVars sets the default-cred-spray vars from the
// discovered login surface when one was recorded. It reports whether it set
// them; without a discovery the recipe stays skipped for missing vars,
// exactly as before.
func applyDiscoveredLoginVars(vars map[string]any, facts []*db.Node) bool {
	dl, ok := discoveredLoginFromFacts(facts)
	if !ok {
		return false
	}
	vars["login_path"] = dl.Path
	vars["user_field"] = dl.UserField
	vars["pass_field"] = dl.PassField
	vars["fail_marker"] = loginFailMarker
	return true
}

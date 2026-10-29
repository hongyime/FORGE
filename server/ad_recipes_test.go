package server

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// adRecipeIDs is the promise this pack makes: exactly one recipe per AD
// lateral technique in ticket 28.
var adRecipeIDs = []string{
	"ad-pass-the-hash",
	"ad-pass-the-ticket",
	"ad-kerberoast",
	"ad-asreproast",
	"ad-smb-relay",
	"ad-adcs-abuse",
	"ad-winrm-exec",
	"ad-wmi-exec",
	"ad-dcom-exec",
	"ad-rdp-hijack",
}

var adTargetTransportRecipes = map[string]bool{
	"ad-rdp-hijack": true,
}

func loadADRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "lateral-recipes-ad")
	if err != nil {
		t.Fatalf("load lateral-recipes-ad: %v", err)
	}
	return set
}

func adRecipeByID(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found", id)
	return recipes.Recipe{}
}

func adStepCommand(t *testing.T, step recipes.Step, index int) string {
	t.Helper()
	command, ok := step.Params["command"].(string)
	if !ok || strings.TrimSpace(command) == "" {
		t.Fatalf("step %d has no bash command", index+1)
	}
	return command
}

// adIntParam reads an integer param as YAML decodes it (int) or as a JSON
// round-trip would (float64).
func adIntParam(t *testing.T, params map[string]any, key string) (int, bool) {
	t.Helper()
	value, ok := params[key]
	if !ok {
		return 0, false
	}
	switch n := value.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		t.Fatalf("%s = %v (%T), want an integer", key, value, value)
		return 0, false
	}
}

func adPlaceholderVars() map[string]string {
	return map[string]string{
		"host": "host.example.test", "domain": "corp.example.test",
		"dc_ip": "10.0.0.10", "username": "svc-test",
		"hash_file": "/tmp/forge-test/hash.handle", "ccache_path": "/tmp/forge-test/krb5cc",
		"users_file": "/tmp/forge-test/users.txt", "out_dir": "/tmp/forge-test/out",
		"relay_target": "relay.example.test", "interface": "eth0",
		"ca_host": "ca.corp.example.test", "template": "VulnTemplate",
		"session_id": "2", "console_session": "1", "task_id": "task-fixture",
		"url": "https://host.example.test/", "ip": "10.0.0.10", "port": "445",
		"objective": "ad-lateral", "role": "worker", "object_id": "ad-fixture",
		"technique": "ad-lateral", "goal": "ad-lateral",
	}
}

func adSubstitute(t *testing.T, text string, vars map[string]string) string {
	t.Helper()
	for name, value := range vars {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	if left := regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`).FindString(text); left != "" {
		t.Fatalf("unsubstituted placeholder %s", left)
	}
	return text
}

// TestADRecipesLoadAndGuard proves every promised recipe loads through the
// strict validator, starts with a clean-skip guard, keeps bounded steps and
// ends in a planner handoff.
func TestADRecipesLoadAndGuard(t *testing.T) {
	set := loadADRecipes(t)
	if set.Len() != len(adRecipeIDs) {
		t.Fatalf("loaded %d recipes, want exactly %d", set.Len(), len(adRecipeIDs))
	}
	seen := map[string]bool{}
	for _, r := range set.Recipes() {
		seen[r.ID] = true
	}
	for _, id := range adRecipeIDs {
		t.Run(id, func(t *testing.T) {
			if !seen[id] {
				t.Fatalf("%s did not load through the strict validator", id)
			}
			r := adRecipeByID(t, set, id)
			if strings.TrimSpace(r.Notes) == "" {
				t.Fatal("notes are empty")
			}
			if len(r.Steps) < 3 {
				t.Fatalf("steps = %d, want guard + work + handoff", len(r.Steps))
			}
			guard := adStepCommand(t, r.Steps[0], 0)
			if !strings.Contains(guard, "for b in ") || !strings.Contains(guard, "exit 0") {
				t.Fatalf("guard step has no `for b in ...` clean skip:\n%s", guard)
			}
			if !strings.Contains(guard, "skip="+id) {
				t.Errorf("guard does not print skip=%s:\n%s", id, guard)
			}
			guardTools, ok := r.Steps[0].Params["guard_tools"].(string)
			if !ok || strings.TrimSpace(guardTools) == "" {
				t.Fatal("guard step has no guard_tools param")
			}
			for _, tool := range strings.Fields(guardTools) {
				if !strings.Contains(guard, tool) {
					t.Errorf("guard list does not cover %q", tool)
				}
			}
			t.Logf("recipe=%s guard_tools=%q", id, guardTools)

			for i, step := range r.Steps {
				if step.NeedsLLM == nil {
					t.Fatalf("step %d must set needs_llm explicitly", i+1)
				}
				if step.TimeoutSeconds < recipes.MinTimeoutSeconds || step.TimeoutSeconds > 300 {
					t.Errorf("step %d timeout_seconds = %d, want 1..300", i+1, step.TimeoutSeconds)
				}
				if *step.NeedsLLM {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(step.Tool), "bash") {
					t.Errorf("step %d tool = %q, want bash", i+1, step.Tool)
				}
				wantTransport := recipes.TransportProxy
				if adTargetTransportRecipes[id] {
					wantTransport = recipes.TransportTarget
				}
				if step.Transport != wantTransport {
					t.Errorf("step %d transport = %q, want %q", i+1, step.Transport, wantTransport)
				}
			}
			last := r.Steps[len(r.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatal("last step must hand off to the planner")
			}
			if _, ok := last.Params["objective"]; !ok {
				t.Fatal("handoff step has no objective")
			}
		})
	}
}

// TestADRecipesThrottleBounded proves every work step carries a lockout-aware
// attempt cap, an inter-attempt delay and a repeated-failure stop, and that the
// shell enforces the same numbers.
func TestADRecipesThrottleBounded(t *testing.T) {
	set := loadADRecipes(t)
	for _, id := range adRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := adRecipeByID(t, set, id)
			workSteps := 0
			for i := 1; i < len(r.Steps)-1; i++ {
				step := r.Steps[i]
				command := adStepCommand(t, step, i)
				maxAttempts, ok := adIntParam(t, step.Params, "max_attempts")
				if !ok {
					t.Fatalf("step %d has no max_attempts", i+1)
				}
				delay, ok := adIntParam(t, step.Params, "delay_seconds")
				if !ok {
					t.Fatalf("step %d has no delay_seconds", i+1)
				}
				if maxAttempts < 1 || maxAttempts > 2 {
					t.Errorf("max_attempts = %d, want 1..2", maxAttempts)
				}
				if delay < 1 || delay > 5 {
					t.Errorf("delay_seconds = %d, want 1..5", delay)
				}
				if !strings.Contains(command, "max_attempts="+strconv.Itoa(maxAttempts)) {
					t.Errorf("shell does not enforce max_attempts=%d", maxAttempts)
				}
				if !strings.Contains(command, "delay_seconds="+strconv.Itoa(delay)) {
					t.Errorf("shell does not enforce delay_seconds=%d", delay)
				}
				if stop, ok := adIntParam(t, step.Params, "stop_after_failures"); ok {
					if stop < 1 || stop > maxAttempts {
						t.Errorf("stop_after_failures = %d, want 1..max_attempts(%d)", stop, maxAttempts)
					}
					if !strings.Contains(command, "stop_after_failures="+strconv.Itoa(stop)) {
						t.Errorf("shell does not enforce stop_after_failures=%d", stop)
					}
				}
				if !strings.Contains(command, "timeout ") {
					t.Error("work step is not wrapped in timeout")
				}
				if maxAttempts > 1 && !strings.Contains(command, "break") {
					t.Error("multi-attempt step has no stop condition")
				}
				if !strings.Contains(command, "mask_secret") {
					t.Error("work step does not mask its output")
				}
				workSteps++
			}
			if workSteps == 0 {
				t.Fatal("recipe has no bounded work step")
			}
		})
	}
}

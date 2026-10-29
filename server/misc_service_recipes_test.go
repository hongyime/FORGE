package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
)

// miscServiceRecipe is one of the Phase 3 attack-side service recipes. The id
// and port must match server/service_dispatch_test.go; the tools are the
// binaries the recipe must guard and skip on.
type miscServiceRecipe struct {
	ID    string
	Port  string
	Tools []string
}

var miscServiceRecipes = []miscServiceRecipe{
	{"ftp-anonymous-spray", "21", []string{"nmap", "hydra"}},
	{"smtp-relay-enum", "25", []string{"swaks"}},
	{"vnc-weak-auth", "5900", []string{"nmap"}},
	{"telnet-default-creds", "23", []string{"nc"}},
	{"snmp-default-communities", "161", []string{"onesixtyone", "snmpwalk"}},
	{"nfs-showmount", "2049", []string{"showmount", "nmap"}},
	{"docker-api-privileged", "2375", []string{"docker"}},
	{"k8s-anon-auth", "6443", []string{"kubectl"}},
	{"kubelet-anon-exec", "10250", []string{"curl"}},
}

func miscServiceRecipeSet(t *testing.T) map[string]recipes.Recipe {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "service-attack-recipes")
	if err != nil {
		t.Fatalf("load service-attack-recipes: %v", err)
	}
	byID := map[string]recipes.Recipe{}
	for _, r := range set.Recipes() {
		byID[r.ID] = r
	}
	return byID
}

// TestMiscServiceRecipesSchema proves every ticket-12 recipe is present, loads
// under the strict recipe validator, guards its binaries in every step, and
// ends in a planner handoff. It also pins the two state-changing services to an
// explicit not-executed record instead of a silent action.
func TestMiscServiceRecipesSchema(t *testing.T) {
	byID := miscServiceRecipeSet(t)

	for _, want := range miscServiceRecipes {
		t.Run(want.ID, func(t *testing.T) {
			recipe, ok := byID[want.ID]
			if !ok {
				t.Fatalf("recipe %q not loaded", want.ID)
			}
			if strings.TrimSpace(recipe.Notes) == "" {
				t.Fatal("notes is empty")
			}
			if len(recipe.Steps) < 3 {
				t.Fatalf("steps=%d, want at least guard + probe + handoff", len(recipe.Steps))
			}
			for i, step := range recipe.Steps {
				if step.NeedsLLM == nil {
					t.Fatalf("step %d: needs_llm is missing", i+1)
				}
				if *step.NeedsLLM {
					continue
				}
				if step.Tool != "bash" {
					t.Fatalf("step %d: tool=%q, want bash", i+1, step.Tool)
				}
				command, _ := step.Params["command"].(string)
				if strings.TrimSpace(command) == "" {
					t.Fatalf("step %d: no command", i+1)
				}
				if !strings.Contains(command, "command -v") || !strings.Contains(command, "exit 0") {
					t.Fatalf("step %d: no binary-presence guard with a clean skip (command -v ... exit 0)", i+1)
				}
			}
			last := recipe.Steps[len(recipe.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatal("last step must hand off to the planner")
			}
			if objective, _ := last.Params["objective"].(string); strings.TrimSpace(objective) == "" {
				t.Fatal("handoff step has no objective")
			}

			joined := miscServiceRecipeCommand(recipe)
			for _, tool := range want.Tools {
				if !strings.Contains(joined, "command -v "+tool) {
					t.Errorf("recipe never guards required tool %q", tool)
				}
			}
			if want.ID == "telnet-default-creds" && strings.Contains(joined, "telnet ") {
				t.Error("telnet recipe must use nc, not the absent telnet client")
			}
			for _, id := range []string{"docker-api-privileged", "kubelet-anon-exec"} {
				if want.ID == id && !strings.Contains(joined, "state_change=not-executed") {
					t.Errorf("%s: state-changing path must be recorded as not-executed", id)
				}
			}
			t.Logf("%s port=%s steps=%d tools=%s", recipe.ID, want.Port, len(recipe.Steps), strings.Join(want.Tools, ","))
		})
	}
}

func miscServiceRecipeCommand(recipe recipes.Recipe) string {
	var b strings.Builder
	for _, step := range recipe.Steps {
		if command, ok := step.Params["command"].(string); ok {
			b.WriteString(command)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// miscRecipeInvoker runs recipe bash steps through /bin/bash with a controlled
// PATH so the missing-tool and present-tool paths can both be proven.
type miscRecipeInvoker struct {
	path string
}

func (m *miscRecipeInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	command, _ := params["command"].(string)
	if tool != "bash" || strings.TrimSpace(command) == "" {
		return "", nil
	}
	return m.exec(ctx, command)
}

func (m *miscRecipeInvoker) Run(ctx context.Context, command string) (string, error) {
	return m.exec(ctx, command)
}

func (m *miscRecipeInvoker) exec(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c", command)
	cmd.Env = append(os.Environ(), "PATH="+m.path, "HOME="+os.TempDir())
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func miscRecipeVars(want miscServiceRecipe) map[string]any {
	vars := recipeVars(&Task{ID: "4242", Goal: "misc service recipe"}, rules.Rule{
		Match: rules.Match{Port: want.Port},
	}, nil)
	vars["host"] = "192.0.2.10"
	return vars
}

// TestMiscServiceRecipeSkipPaths runs every recipe with an empty PATH and
// proves each step reports a clean skip naming the absent tool instead of
// failing the recipe.
func TestMiscServiceRecipeSkipPaths(t *testing.T) {
	byID := miscServiceRecipeSet(t)
	empty := t.TempDir()
	inv := &miscRecipeInvoker{path: empty}

	for _, want := range miscServiceRecipes {
		t.Run(want.ID, func(t *testing.T) {
			recipe, ok := byID[want.ID]
			if !ok {
				t.Fatalf("recipe %q not loaded", want.ID)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30_000_000_000)
			defer cancel()
			res, err := recipes.RunWithTransport(ctx, inv, inv, recipe, miscRecipeVars(want))
			if err != nil {
				t.Fatalf("missing-tool run failed: %v", err)
			}
			if !res.Handoff {
				t.Fatal("recipe did not hand off after skipping")
			}
			if len(res.Steps) != len(recipe.Steps)-1 {
				t.Fatalf("executed steps=%d, want %d pre-handoff steps", len(res.Steps), len(recipe.Steps)-1)
			}
			for _, step := range res.Steps {
				if !step.OK {
					t.Fatalf("step %d failed instead of skipping: %s", step.Index+1, step.Error)
				}
				if !strings.Contains(step.Output, "skip="+want.ID) || !strings.Contains(step.Output, "missing=") {
					t.Fatalf("step %d output=%q, want a clean skip naming the missing tool", step.Index+1, step.Output)
				}
			}
			t.Logf("%s skip=%q", want.ID, strings.TrimSpace(res.Steps[0].Output))
		})
	}
}

// TestMiscServiceRecipeGuardPresent proves the same recipes take the guarded
// path when the tools exist. The tools are stubs, so no real network or Docker
// call leaves the test.
func TestMiscServiceRecipeGuardPresent(t *testing.T) {
	byID := miscServiceRecipeSet(t)
	stubs := t.TempDir()
	tools := map[string]bool{}
	for _, want := range miscServiceRecipes {
		for _, tool := range want.Tools {
			tools[tool] = true
		}
	}
	for tool := range tools {
		path := filepath.Join(stubs, tool)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", tool, err)
		}
	}
	inv := &miscRecipeInvoker{path: stubs + ":" + os.Getenv("PATH")}

	for _, want := range miscServiceRecipes {
		t.Run(want.ID, func(t *testing.T) {
			recipe, ok := byID[want.ID]
			if !ok {
				t.Fatalf("recipe %q not loaded", want.ID)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30_000_000_000)
			defer cancel()
			res, err := recipes.RunWithTransport(ctx, inv, inv, recipe, miscRecipeVars(want))
			if err != nil {
				t.Fatalf("guarded run failed: %v", err)
			}
			if !res.Handoff {
				t.Fatal("recipe did not hand off")
			}
			if len(res.Steps) == 0 {
				t.Fatal("no steps ran")
			}
			if !strings.Contains(res.Steps[0].Output, "guard="+want.ID) {
				t.Fatalf("guard step output=%q, want guard=%s", res.Steps[0].Output, want.ID)
			}
			for _, step := range res.Steps {
				if strings.Contains(step.Output, "skip="+want.ID) {
					t.Fatalf("step %d skipped even though its tools exist: %q", step.Index+1, step.Output)
				}
			}
			t.Logf("%s guard=%q", want.ID, strings.TrimSpace(res.Steps[0].Output))
		})
	}
}

// TestMiscServiceRecipeVarsCarryDispatchPort proves the runtime supplies the
// matched dispatch port, so the {port} placeholders in these recipes resolve
// from the same rule that selected them.
func TestMiscServiceRecipeVarsCarryDispatchPort(t *testing.T) {
	vars := recipeVars(&Task{ID: "task-1", Goal: "enumerate"}, rules.Rule{
		Match: rules.Match{Port: "2375"},
	}, nil)
	if got := vars["port"]; got != "2375" {
		t.Fatalf("recipe port = %v, want the matched dispatch port 2375", got)
	}
}

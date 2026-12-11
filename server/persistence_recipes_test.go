package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// persistenceRecipeIDs is the whole Phase 8 contract: the lateral recipes, the
// persistence mechanisms, the cloud pointer and the paired restore.
var persistenceRecipeIDs = []string{
	"lateral-credential-reuse", "lateral-service-pivot", "lateral-ssh-key-plant",
	"persist-bind-listener", "persist-cloud-reference", "persist-cron",
	"persist-restore", "persist-run-key", "persist-scheduled-task", "persist-service",
	"persist-ssh-key", "persist-webshell", "persist-wmi-subscription",
}

// persistenceReadOnly are the recipes that change nothing on the target, so
// they record no inverse. Every other recipe must record at least one.
var persistenceReadOnly = map[string]bool{
	"lateral-credential-reuse": true,
	"lateral-service-pivot":    true,
	"persist-cloud-reference":  true,
}

func loadPersistenceRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	root := skillsDir()
	if root == "" {
		t.Skip("skills root not found")
	}
	set, err := recipes.LoadSkill(root, "persistence-recipes")
	if err != nil {
		t.Fatalf("load persistence-recipes: %v", err)
	}
	return set
}

func persistenceRecipe(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found in persistence-recipes", id)
	return recipes.Recipe{}
}

func persistenceCommand(step recipes.Step) string {
	cmd, _ := step.Params["command"].(string)
	return cmd
}

func persistenceInt(step recipes.Step, key string) (int, bool) {
	switch v := step.Params[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

func persistenceHas(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func persistenceVars() map[string]string {
	return map[string]string{
		"host": "host.example.test", "task_id": "task-fixture",
		"task_command": "C:\\Windows\\Temp\\forge-task-fixture.exe",
		"service_bin":  "/bin/true", "cron_command": "/bin/true",
		"run_key_command": "C:\\Windows\\System32\\whoami.exe",
		"ssh_key_dir":     "/tmp/forge-task-fixture", "ssh_target": "operator@host.example.test",
		"wmi_payload": "cmd.exe /c whoami", "web_root": "/var/www/html",
		"webshell_url": "https://host.example.test/.forge-task-fixture.php",
		"bind_addr":    "127.0.0.1", "bind_port": "11081", "bind_target": "10.0.0.5:445",
		"internal_host": "10.0.0.5", "internal_port": "445",
		"cred_file": "/tmp/forge-task-fixture/cred.handle",
		"username":  "svc-test", "service": "ssh",
		"url": "https://host.example.test/", "domain": "example.test",
		"ip": "10.0.0.5", "port": "445", "objective": "persistence",
	}
}

var persistencePlaceholder = regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`)

// persistenceSubstitute fills every declared placeholder, then fails if any is
// left, so a new placeholder without a test value cannot slip through.
func persistenceSubstitute(t *testing.T, text string, vars map[string]string) string {
	t.Helper()
	for name, value := range vars {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	if left := persistencePlaceholder.FindString(text); left != "" {
		t.Fatalf("unsubstituted placeholder %s", left)
	}
	return text
}

// TestPersistenceRecipesLoad locks the pack's ids, capability metadata and
// reversibility: every persistence/lateral action is reversible, every recipe
// declares a precondition and a valid noise level.
func TestPersistenceRecipesLoad(t *testing.T) {
	set := loadPersistenceRecipes(t)
	if set.Len() != len(persistenceRecipeIDs) {
		t.Fatalf("recipes = %d, want %d", set.Len(), len(persistenceRecipeIDs))
	}
	for _, id := range persistenceRecipeIDs {
		r := persistenceRecipe(t, set, id)
		if err := r.Meta.Validate(); err != nil {
			t.Errorf("%s metadata: %v", id, err)
		}
		if !r.Reversible {
			t.Errorf("%s is not reversible", id)
		}
		if r.Noise < 3 || r.Noise > 5 {
			t.Errorf("%s noise = %d, want 3..5", id, r.Noise)
		}
		if len(r.Preconditions) == 0 {
			t.Errorf("%s declares no precondition", id)
		}
		if strings.TrimSpace(r.Notes) == "" {
			t.Errorf("%s has no notes", id)
		}
		if id == "persist-restore" {
			continue
		}
		if !persistenceHas(r.Produces, "persistence") && !persistenceHas(r.Produces, "foothold") {
			t.Errorf("%s produces %v, want persistence or foothold", id, r.Produces)
		}
	}
}

// TestLateralRecipesMetadata pins the lateral split so the pack cannot duplicate
// the AD lateral pack and cannot claim a foothold it does not produce.
func TestLateralRecipesMetadata(t *testing.T) {
	set := loadPersistenceRecipes(t)
	reuse := persistenceRecipe(t, set, "lateral-credential-reuse")
	if reuse.Entry != "low-priv-creds" || !persistenceHas(reuse.Produces, "foothold") {
		t.Fatalf("credential reuse meta = %+v, want low-priv-creds/foothold", reuse.Meta)
	}
	pivot := persistenceRecipe(t, set, "lateral-service-pivot")
	if pivot.Entry != "none" || !persistenceHas(pivot.Produces, "foothold") {
		t.Fatalf("service pivot meta = %+v, want none/foothold", pivot.Meta)
	}
	plant := persistenceRecipe(t, set, "lateral-ssh-key-plant")
	if !persistenceHas(plant.Produces, "foothold") || !persistenceHas(plant.Produces, "persistence") {
		t.Fatalf("ssh key plant produces = %v, want foothold+persistence", plant.Produces)
	}
	for _, r := range set.Recipes() {
		if strings.HasPrefix(r.ID, "ad-") {
			t.Errorf("persistence pack duplicates AD lateral recipe %s", r.ID)
		}
		for _, step := range r.Steps {
			if strings.Contains(persistenceCommand(step), "chisel ") {
				t.Errorf("%s calls chisel directly instead of the tunnel tool", r.ID)
			}
		}
	}
}

// TestPersistenceRecipesGuardsAndTimeouts proves every recipe starts with a
// guard that skips cleanly on an empty PATH, keeps bounded step timeouts, uses
// an allowed transport and ends in a planner handoff (except the restore).
func TestPersistenceRecipesGuardsAndTimeouts(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, r := range set.Recipes() {
		t.Run(r.ID, func(t *testing.T) {
			guard := r.Steps[0]
			cmd := persistenceCommand(guard)
			if guard.Tool != "bash" || !strings.Contains(cmd, "for b in ") || !strings.Contains(cmd, "exit 0") {
				t.Fatalf("guard = tool %q, want a bash presence loop with a clean skip:\n%s", guard.Tool, cmd)
			}
			if !strings.Contains(cmd, "skip="+r.ID) {
				t.Errorf("guard does not print skip=%s", r.ID)
			}
			if guardTools, _ := guard.Params["guard_tools"].(string); strings.TrimSpace(guardTools) != "" {
				for _, tool := range strings.Fields(guardTools) {
					if !strings.Contains(cmd, tool) {
						t.Errorf("guard does not check %q", tool)
					}
				}
			}
			out := runPersistenceGuard(t, cmd)
			if !strings.Contains(out, "skip="+r.ID) {
				t.Errorf("guard did not skip with an empty PATH:\n%s", out)
			}
			for i, step := range r.Steps {
				if step.TimeoutSeconds < 1 || step.TimeoutSeconds > 300 {
					t.Errorf("step %d timeout = %d, want 1..300", i+1, step.TimeoutSeconds)
				}
				if step.NeedsLLM == nil {
					t.Errorf("step %d has no needs_llm", i+1)
				}
				switch step.Transport {
				case recipes.TransportLocal, recipes.TransportTarget, recipes.TransportProxy:
				default:
					t.Errorf("step %d transport = %q", i+1, step.Transport)
				}
			}
			if r.ID == "persist-restore" {
				return
			}
			last := r.Steps[len(r.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Error("last step must hand off to the planner")
			}
			if _, ok := last.Params["objective"]; !ok {
				t.Error("handoff step has no objective")
			}
		})
	}
}

// runPersistenceGuard executes a guard with an empty PATH, which no external
// tool can satisfy, so a correct guard exits 0 through its skip branch.
func runPersistenceGuard(t *testing.T, command string) string {
	t.Helper()
	empty := t.TempDir()
	cmd := exec.Command("/bin/bash", "-c", command)
	cmd.Env = []string{"PATH=" + empty, "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard exited non-zero with an empty PATH: %v\n%s", err, out)
	}
	return string(out)
}

// TestPersistenceRecipesShellSyntax parses every executable step with bash -n so
// a quoting or heredoc mistake fails here instead of at runtime.
func TestPersistenceRecipesShellSyntax(t *testing.T) {
	set := loadPersistenceRecipes(t)
	vars := persistenceVars()
	for _, r := range set.Recipes() {
		for i, step := range r.Steps {
			if strings.TrimSpace(step.Tool) != "bash" {
				continue
			}
			script := persistenceSubstitute(t, persistenceCommand(step), vars)
			if out, err := exec.Command("/bin/bash", "-n", "-c", script).CombinedOutput(); err != nil {
				t.Errorf("%s step %d is not valid bash: %v\n%s", r.ID, i+1, err, out)
			}
		}
	}
}

// TestPersistenceRecipesDocumented pins every recipe id and the inverse contract
// in SKILL.md so the pack contract and the files cannot drift.
func TestPersistenceRecipesDocumented(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "persistence-recipes", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, id := range persistenceRecipeIDs {
		if !strings.Contains(doc, "`"+id+"`") {
			t.Errorf("SKILL.md does not list recipe id %q", id)
		}
	}
	for _, want := range []string{"inverse_json", "reversible", "noise", "guard"} {
		if !strings.Contains(strings.ToLower(doc), want) {
			t.Errorf("SKILL.md does not document %q", want)
		}
	}
	if len(doc) < 5000 {
		t.Errorf("SKILL.md is %d bytes, want the full pack contract", len(doc))
	}
}

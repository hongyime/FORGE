package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// persistenceRecipeIDs is the whole pack contract: three lateral recipes, seven
// persistence mechanisms, a cloud pointer and the paired restore.
var persistenceRecipeIDs = []string{
	"lateral-ssh-key-plant",
	"lateral-credential-reuse",
	"lateral-service-pivot",
	"persist-scheduled-task",
	"persist-service",
	"persist-cron",
	"persist-ssh-key",
	"persist-wmi-subscription",
	"persist-webshell",
	"persist-bind-listener",
	"persist-cloud-reference",
	"persist-restore",
}

var persistenceLateralIDs = []string{
	"lateral-ssh-key-plant",
	"lateral-credential-reuse",
	"lateral-service-pivot",
}

// persistenceReadOnlyIDs change nothing on the target, so they record no inverse.
var persistenceReadOnlyIDs = map[string]bool{
	"lateral-credential-reuse": true,
	"lateral-service-pivot":    true,
	"persist-cloud-reference":  true,
}

// persistenceInverseFloor is the minimum number of inverse_json records each
// mutating recipe must emit for its changes.
var persistenceInverseFloor = map[string]int{
	"lateral-ssh-key-plant":    1,
	"persist-scheduled-task":   1,
	"persist-service":          1,
	"persist-cron":             1,
	"persist-ssh-key":          1,
	"persist-wmi-subscription": 1,
	"persist-webshell":         1,
	"persist-bind-listener":    1,
}

// persistenceWriteVerbs catches a bash step that changes target state without an
// inverse record. Verification/guard steps contain none of these.
var persistenceWriteVerbs = regexp.MustCompile(`(?i)(schtasks /create|sc\.exe create|systemctl enable --now|ssh-keygen -q|Set-WmiInstance|> "\$path"|>> "\$HOME/\.ssh/authorized_keys"|crontab - 2>)`)

func loadPersistenceRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "persistence-recipes")
	if err != nil {
		t.Fatalf("load persistence-recipes: %v", err)
	}
	return set
}

func persistenceRecipeByID(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found", id)
	return recipes.Recipe{}
}

func persistenceStepCommand(t *testing.T, step recipes.Step, index int) string {
	t.Helper()
	command, ok := step.Params["command"].(string)
	if !ok || strings.TrimSpace(command) == "" {
		t.Fatalf("step %d has no bash command", index+1)
	}
	return command
}

func persistenceIntParam(t *testing.T, params map[string]any, key string) (int, bool) {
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

func persistenceVars() map[string]string {
	return map[string]string{
		"host": "host.example.test", "task_id": "task-fixture",
		"task_command": "C:\\Windows\\Temp\\forge-task-fixture.exe",
		"service_bin":  "/bin/true", "cron_command": "/bin/true",
		"ssh_key_dir": "/tmp/forge-task-fixture", "ssh_target": "operator@host.example.test",
		"wmi_payload": "cmd.exe /c whoami", "web_root": "/var/www/html",
		"webshell_url": "https://host.example.test/.forge-task-fixture.php",
		"bind_addr":    "127.0.0.1", "bind_port": "11081",
		"bind_target":   "10.0.0.5:445",
		"internal_host": "10.0.0.5", "internal_port": "445",
		"cred_file": "/tmp/forge-task-fixture/cred.handle",
		"username":  "svc-test", "service": "ssh",
		"url": "https://host.example.test/", "domain": "example.test",
		"ip": "10.0.0.5", "port": "445", "objective": "persistence",
		"role": "worker", "object_id": "persist-fixture",
		"technique": "persistence", "goal": "persistence",
	}
}

func persistenceSubstitute(t *testing.T, text string, vars map[string]string) string {
	t.Helper()
	for name, value := range vars {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	if left := regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`).FindString(text); left != "" {
		t.Fatalf("unsubstituted placeholder %s", left)
	}
	return text
}

// persistenceInverseRecords parses every inverse_json line on its own, taking the
// whole remainder after the marker so a placeholder inside the JSON string does
// not truncate the record the way a single-level regex would. The engine parser
// reads the same whole line after placeholder substitution.
func persistenceInverseRecords(t *testing.T, command string) []recipeInverseRecord {
	t.Helper()
	var out []recipeInverseRecord
	for _, line := range strings.Split(command, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "inverse_json=")
		if idx < 0 {
			continue
		}
		payload := strings.TrimSpace(line[idx+len("inverse_json="):])
		payload = strings.TrimRight(payload, `'\"`)
		payload = strings.TrimSpace(payload)
		if !strings.HasPrefix(payload, "{") {
			continue
		}
		var rec recipeInverseRecord
		if err := json.Unmarshal([]byte(payload), &rec); err != nil {
			t.Fatalf("unparsable inverse record %q: %v", payload, err)
		}
		out = append(out, rec)
	}
	return out
}

// TestPersistenceRecipesLoad proves every promised recipe loads through the
// strict validator with the scheduling metadata ticket 29 requires.
func TestPersistenceRecipesLoad(t *testing.T) {
	set := loadPersistenceRecipes(t)
	if set.Len() != len(persistenceRecipeIDs) {
		t.Fatalf("loaded %d recipes, want exactly %d", set.Len(), len(persistenceRecipeIDs))
	}
	allowedEntry := map[string]bool{"none": true, "low-priv-creds": true, "admin": true}
	for _, id := range persistenceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := persistenceRecipeByID(t, set, id)
			if strings.TrimSpace(r.Notes) == "" {
				t.Fatal("notes are empty")
			}
			if r.Noise < 2 || r.Noise > 5 {
				t.Errorf("noise = %d, want 2..5", r.Noise)
			}
			if !allowedEntry[r.Entry] {
				t.Errorf("entry = %q, want none, low-priv-creds or admin", r.Entry)
			}
			if !r.Reversible {
				t.Error("reversible must be true: every recipe records an inverse pair")
			}
			if len(r.Preconditions) == 0 {
				t.Error("preconditions are empty")
			}
			for _, p := range r.Produces {
				switch p {
				case "creds", "foothold", "persistence", "data":
				default:
					t.Errorf("produces value %q is invalid", p)
				}
			}
			t.Logf("recipe=%s noise=%d entry=%s produces=%v", id, r.Noise, r.Entry, r.Produces)
		})
	}
}

// TestLateralRecipesLoadAndGuard covers the lateral subset: the three recipes
// reuse the credential-reuse and tunnel surfaces instead of a second pack.
func TestLateralRecipesLoadAndGuard(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, id := range persistenceLateralIDs {
		t.Run(id, func(t *testing.T) {
			r := persistenceRecipeByID(t, set, id)
			if len(r.Steps) < 3 {
				t.Fatalf("steps = %d, want guard + work + handoff", len(r.Steps))
			}
			guard := persistenceStepCommand(t, r.Steps[0], 0)
			if !strings.Contains(guard, "for b in ") || !strings.Contains(guard, "exit 0") {
				t.Fatalf("guard has no clean skip loop:\n%s", guard)
			}
			last := r.Steps[len(r.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatal("last step must hand off to the planner")
			}
			if _, ok := last.Params["objective"]; !ok {
				t.Fatal("handoff step has no objective")
			}
			if id == "lateral-credential-reuse" {
				text := ""
				for i, step := range r.Steps {
					if step.NeedsLLM != nil && *step.NeedsLLM {
						continue
					}
					text += persistenceStepCommand(t, step, i)
				}
				for _, want := range []string{"mask_secret", "max_attempts=2", "delay_seconds=3", "stop_after_failures=2"} {
					if !strings.Contains(text, want) {
						t.Errorf("credential reuse does not contain %q", want)
					}
				}
			}
			if id == "lateral-service-pivot" {
				for _, step := range r.Steps {
					cmd, ok := step.Params["command"].(string)
					if ok && strings.Contains(cmd, "chisel") {
						t.Error("pivot recipe calls chisel directly instead of the tunnel surface")
					}
				}
			}
		})
	}
}

// TestPersistenceRecipesGuardAndTimeout proves every recipe starts with a
// binary/context guard that skips cleanly, keeps bounded step timeouts, uses the
// right transport, and ends in a planner handoff (the restore recipe is terminal).
func TestPersistenceRecipesGuardAndTimeout(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, id := range persistenceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := persistenceRecipeByID(t, set, id)
			guard := persistenceStepCommand(t, r.Steps[0], 0)
			if !strings.Contains(guard, "for b in ") || !strings.Contains(guard, "exit 0") {
				t.Fatalf("guard has no clean skip loop:\n%s", guard)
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
				if strings.EqualFold(strings.TrimSpace(step.Tool), "bash") {
					continue
				}
				if id == "persist-bind-listener" && strings.EqualFold(strings.TrimSpace(step.Tool), "tunnel") {
					continue
				}
				t.Errorf("step %d tool = %q, want bash (or the tunnel tool only for bind listener)", i+1, step.Tool)
			}
			if id == "persist-restore" {
				last := r.Steps[len(r.Steps)-1]
				if last.NeedsLLM != nil && *last.NeedsLLM {
					t.Fatal("restore is terminal and must not hand off")
				}
				return
			}
			last := r.Steps[len(r.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatal("last step must hand off to the planner")
			}
			if _, ok := last.Params["objective"]; !ok {
				t.Fatal("handoff step has no objective")
			}
			t.Logf("recipe=%s guard_tools=%q steps=%d", id, guardTools, len(r.Steps))
		})
	}
}

// TestPersistenceRecipesInversePairs proves every mutating bash step emits a
// machine-readable inverse record in the ticket-21 shape, and that each recipe
// carries at least the required number of pairs.
func TestPersistenceRecipesInversePairs(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, id := range persistenceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := persistenceRecipeByID(t, set, id)
			total := 0
			for i, step := range r.Steps {
				cmd, ok := step.Params["command"].(string)
				if !ok || strings.TrimSpace(cmd) == "" {
					continue
				}
				invs := persistenceInverseRecords(t, cmd)
				total += len(invs)
				for _, inv := range invs {
					if strings.TrimSpace(inv.Action) == "" || strings.TrimSpace(inv.Inverse) == "" || strings.TrimSpace(inv.Target) == "" {
						t.Fatalf("step %d has an incomplete inverse record: %+v", i+1, inv)
					}
					if inv.Action == inv.Inverse {
						t.Fatalf("step %d inverse duplicates the action: %+v", i+1, inv)
					}
				}
				if !persistenceReadOnlyIDs[id] && id != "persist-restore" && persistenceWriteVerbs.MatchString(cmd) && len(invs) == 0 {
					t.Fatalf("step %d mutates target state without an inverse_json record:\n%s", i+1, cmd)
				}
			}
			if floor := persistenceInverseFloor[id]; total < floor {
				t.Fatalf("recorded %d inverse pairs, want at least %d", total, floor)
			}
			if persistenceReadOnlyIDs[id] && total != 0 {
				t.Fatalf("read-only recipe %s recorded %d inverse pairs, want none", id, total)
			}
			t.Logf("recipe=%s inverse_pairs=%d", id, total)
		})
	}
}

// TestPersistenceRecipesBindListener proves the bind listener reuses the managed
// tunnel tool, records its inverse, and closes the listener in a paired step.
func TestPersistenceRecipesBindListener(t *testing.T) {
	set := loadPersistenceRecipes(t)
	r := persistenceRecipeByID(t, set, "persist-bind-listener")
	listener := -1
	for i, step := range r.Steps {
		if !strings.EqualFold(strings.TrimSpace(step.Tool), "tunnel") {
			continue
		}
		listener = i
		if action, _ := step.Params["action"].(string); action != "listen" {
			t.Fatalf("tunnel action = %q, want listen", action)
		}
		if listen, _ := step.Params["listen"].(string); listen != "{bind_addr}:{bind_port}" {
			t.Fatalf("listen = %q, want {bind_addr}:{bind_port}", listen)
		}
		if target, _ := step.Params["target"].(string); target != "{bind_target}" {
			t.Fatalf("target = %q, want {bind_target}", target)
		}
		duration, ok := persistenceIntParam(t, step.Params, "duration_seconds")
		if !ok || duration < 1 || duration > 300 {
			t.Fatalf("duration_seconds = %d, want 1..300", duration)
		}
		if sessions, ok := persistenceIntParam(t, step.Params, "max_sessions"); !ok || sessions < 1 || sessions > 16 {
			t.Fatalf("max_sessions = %d, want 1..16", sessions)
		}
	}
	if listener < 0 {
		t.Fatal("bind-listener recipe has no tunnel listener step")
	}
	closed := false
	for i := listener + 1; i < len(r.Steps); i++ {
		cmd, ok := r.Steps[i].Params["command"].(string)
		if !ok {
			continue
		}
		if strings.Contains(cmd, "ss -ltn") && strings.Contains(cmd, "listener_close=closed") {
			closed = true
		}
	}
	if !closed {
		t.Fatal("bind-listener recipe has no paired close step after the listener")
	}
	joined := ""
	for _, step := range r.Steps {
		if cmd, ok := step.Params["command"].(string); ok {
			joined += cmd + "\n"
		}
	}
	if !strings.Contains(joined, `"target":"{bind_addr}:{bind_port}"`) {
		t.Error("bind listener does not record an inverse for its socket")
	}
	if strings.Contains(joined, "chisel ") {
		t.Error("bind listener calls chisel directly instead of the tunnel tool")
	}
}

// TestPersistRestoreCoversEveryMechanism proves the paired restore recipe
// removes every artifact the mutating recipes create, idempotently.
func TestPersistRestoreCoversEveryMechanism(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "persistence-recipes", "recipes", "persist-restore.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"schtasks /delete",
		"sc.exe delete",
		"systemctl disable --now",
		`grep -v "$marker"`,
		`sed -i "/$marker/d" "$HOME/.ssh/authorized_keys"`,
		"__FilterToConsumerBinding",
		"Remove-WmiObject",
		".forge-{task_id}.php",
		"restore_webshell",
		"restore_listener",
		"restore_remote_key",
		"|| true",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("persist-restore is missing %q", want)
		}
	}
}

// TestPersistenceRecipesNoSecret proves no recipe carries a literal credential,
// private key, hash or password assignment.
func TestPersistenceRecipesNoSecret(t *testing.T) {
	set := loadPersistenceRecipes(t)
	ntHash := regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	privateKey := regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)
	awsKey := regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	password := regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*[^\s*]`)
	for _, id := range persistenceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			text := persistenceRecipeByID(t, set, id).Notes
			for _, step := range persistenceRecipeByID(t, set, id).Steps {
				if cmd, ok := step.Params["command"].(string); ok {
					text += "\n" + cmd
				}
				if obj, ok := step.Params["objective"].(string); ok {
					text += "\n" + obj
				}
			}
			for name, re := range map[string]*regexp.Regexp{
				"NTLM-sized hash": ntHash,
				"private key":     privateKey,
				"AWS access key":  awsKey,
				"password":        password,
			} {
				if loc := re.FindString(text); loc != "" {
					t.Errorf("literal %s in recipe: %q", name, loc)
				}
			}
		})
	}
}

// TestPersistenceRecipesToolPresenceSkip runs every guard with an empty PATH and
// proves it prints its skip marker and exits 0 instead of failing the task.
func TestPersistenceRecipesToolPresenceSkip(t *testing.T) {
	set := loadPersistenceRecipes(t)
	vars := persistenceVars()
	emptyPath := t.TempDir()
	for _, id := range persistenceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := persistenceRecipeByID(t, set, id)
			guard := persistenceSubstitute(t, persistenceStepCommand(t, r.Steps[0], 0), vars)
			cmd := exec.Command("/bin/bash", "-c", guard)
			cmd.Env = []string{"PATH=" + emptyPath, "HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("guard exited non-zero with empty PATH: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "skip="+id) {
				t.Fatalf("guard did not print skip=%s:\n%s", id, out)
			}
			t.Logf("recipe=%s skip_ok=true", id)
		})
	}
}

// TestPersistenceRecipesDocumented pins every recipe id in SKILL.md so the pack
// contract and the files cannot drift.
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
	if !strings.Contains(doc, "inverse_json") {
		t.Error("SKILL.md does not document the inverse_json contract")
	}
	if len(doc) < 5000 {
		t.Errorf("SKILL.md is %d bytes, want the full pack contract", len(doc))
	}
}

// TestLateralRecipesInversePairFixture pins the exact inverse-pair shape shared
// with ticket 31's cleanup consumer.
func TestLateralRecipesInversePairFixture(t *testing.T) {
	set := loadPersistenceRecipes(t)
	r := persistenceRecipeByID(t, set, "lateral-ssh-key-plant")
	found := false
	for _, step := range r.Steps {
		cmd, ok := step.Params["command"].(string)
		if !ok {
			continue
		}
		for _, inv := range persistenceInverseRecords(t, cmd) {
			found = true
			if !strings.Contains(inv.Inverse, "sed -i /forge-{task_id}/d") {
				t.Errorf("remote key inverse = %q, want the marker-scoped sed delete", inv.Inverse)
			}
			t.Logf("inverse action=%q inverse=%q target=%q", inv.Action, inv.Inverse, inv.Target)
		}
	}
	if !found {
		t.Fatal("lateral-ssh-key-plant records no inverse pair")
	}
	if _, ok := persistenceInverseFloor["lateral-ssh-key-plant"]; !ok {
		t.Fatalf("inverse floor uses %s", strconv.Itoa(persistenceInverseFloor["lateral-ssh-key-plant"]))
	}
}

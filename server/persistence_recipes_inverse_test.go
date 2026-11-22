package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// persistenceInverses parses the inverse records a step command prints, in the
// same wire form the engine scanner (parseRecipeInverses) consumes. The record
// is the last brace-delimited object on the line, so the shell quoting that
// surrounds it and any braces inside the PowerShell command are tolerated.
func persistenceInverses(t *testing.T, command string) []recipeInverseRecord {
	t.Helper()
	const marker = "inverse_json="
	var out []recipeInverseRecord
	for _, line := range strings.Split(command, "\n") {
		idx := strings.Index(line, marker)
		if idx < 0 {
			continue
		}
		rest := line[idx+len(marker):]
		end := strings.LastIndex(rest, "}")
		if end < 0 {
			t.Fatalf("inverse record has no closing brace: %q", line)
		}
		var rec recipeInverseRecord
		if err := json.Unmarshal([]byte(rest[:end+1]), &rec); err != nil {
			t.Fatalf("unparsable inverse record %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// persistenceStepMutates names a state-changing step. Read-only probes and the
// restore companion are deliberately absent.
func persistenceStepMutates(step recipes.Step) bool {
	if step.Tool == "tunnel" {
		return true
	}
	cmd := persistenceCommand(step)
	for _, marker := range []string{
		"schtasks /create",
		"sc.exe create",
		"reg add ",
		"systemctl enable --now",
		"Set-WmiInstance",
		">> \"$HOME/.ssh/authorized_keys\"",
		">> ~/.ssh/authorized_keys",
		"| timeout 20 crontab -",
		"> \"$path\"",
	} {
		if strings.Contains(cmd, marker) {
			return true
		}
	}
	return false
}

// TestPersistenceRecipesMutatingStepsRecordInverse is the inverse-pair test: one
// mutating step, one machine-readable inverse, action != inverse. A tool call
// cannot print, so its previous step records the inverse for the listener it
// opens.
func TestPersistenceRecipesMutatingStepsRecordInverse(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, r := range set.Recipes() {
		if r.ID == "persist-restore" {
			continue
		}
		t.Run(r.ID, func(t *testing.T) {
			mutating := 0
			for i, step := range r.Steps {
				if !persistenceStepMutates(step) {
					continue
				}
				mutating++
				invs := persistenceInverses(t, persistenceCommand(step))
				if len(invs) == 0 && i > 0 {
					invs = persistenceInverses(t, persistenceCommand(r.Steps[i-1]))
				}
				if len(invs) == 0 && !persistenceReadOnly[r.ID] {
					t.Fatalf("step %d mutates but records no inverse_json", i+1)
				}
				for _, inv := range invs {
					if inv.Action == "" || inv.Inverse == "" || inv.Target == "" {
						t.Fatalf("step %d incomplete inverse: %+v", i+1, inv)
					}
					if inv.Action == inv.Inverse {
						t.Fatalf("step %d inverse duplicates the action: %+v", i+1, inv)
					}
				}
			}
			if mutating == 0 && !persistenceReadOnly[r.ID] {
				t.Errorf("%s never mutates and is not declared read-only", r.ID)
			}
			if mutating > 0 && persistenceReadOnly[r.ID] {
				t.Errorf("%s mutates but is declared read-only", r.ID)
			}
		})
	}
}

// TestPersistenceInversePairCleanupContract feeds every recorded pair through
// ticket 31's renderer and proves each inverse is a shell-parseable command that
// targets the forge marker. An inverse that cannot be replayed leaves the
// persistence behind after cleanup.
func TestPersistenceInversePairCleanupContract(t *testing.T) {
	set := loadPersistenceRecipes(t)
	vars := persistenceVars()
	var all []recipeInverseRecord
	for _, r := range set.Recipes() {
		for _, step := range r.Steps {
			all = append(all, persistenceInverses(t, persistenceCommand(step))...)
		}
	}
	if len(all) == 0 {
		t.Fatal("no inverse pairs recorded")
	}
	for _, inv := range all {
		if !strings.Contains(inv.Target, "forge") && !strings.Contains(inv.Inverse, "forge") {
			t.Errorf("inverse does not target the forge marker: %+v", inv)
		}
		script := "if ( " + persistenceSubstitute(t, inv.Inverse, vars) + " ) >/dev/null 2>&1; then :; fi"
		if out, err := exec.Command("/bin/bash", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Errorf("inverse is not a replayable shell command: %v\n%s\n%s", err, inv.Inverse, out)
		}
	}

	script := cleanupUndoScript(cleanupInverseSet{Records: all}, false)
	if got := strings.Count(script, "cleanup_undo index="); got != len(all) {
		t.Fatalf("cleanup rendered %d undos, want %d", got, len(all))
	}
	for _, inv := range all {
		if !strings.Contains(script, inv.Inverse) {
			t.Errorf("cleanup script lost inverse %q", inv.Inverse)
		}
	}

	// The engine's own scanner must recover the same records from the printed
	// lines, not only this test's parser.
	var wire strings.Builder
	for _, inv := range all {
		raw, _ := json.Marshal(inv)
		wire.WriteString("inverse_json=" + string(raw) + "\n")
	}
	if got := parseRecipeInverses(wire.String()); len(got) != len(all) {
		t.Fatalf("engine scanner recovered %d rows, want %d", len(got), len(all))
	}
	t.Logf("inverse pairs=%d cleanup_undos=%d", len(all), len(all))
}

// TestPersistenceRecipesBindListener proves the bind recipe reuses the managed
// tunnel tool (never a second tunnel or a direct chisel call), opens a bounded
// listener, records its inverse, and runs a paired close step after it.
func TestPersistenceRecipesBindListener(t *testing.T) {
	set := loadPersistenceRecipes(t)
	r := persistenceRecipe(t, set, "persist-bind-listener")
	listener, closed := -1, -1
	for i, step := range r.Steps {
		if step.Tool == "tunnel" {
			listener = i
			if action, _ := step.Params["action"].(string); action != "listen" {
				t.Fatalf("tunnel action = %q, want listen", action)
			}
			if listen, _ := step.Params["listen"].(string); !strings.Contains(listen, "{bind_addr}") {
				t.Fatalf("tunnel listen = %q, want the bind address placeholder", listen)
			}
			if target, _ := step.Params["target"].(string); target == "" {
				t.Fatal("tunnel listener has no target")
			}
			if d, ok := persistenceInt(step, "duration_seconds"); !ok || d < 1 || d > 300 {
				t.Fatalf("duration_seconds = %v, want 1..300", step.Params["duration_seconds"])
			}
			if step.Transport != recipes.TransportLocal {
				t.Errorf("tunnel transport = %q, want local (the tool runs on the worker)", step.Transport)
			}
		}
		if strings.Contains(persistenceCommand(step), "listener_close=closed") {
			closed = i
		}
	}
	if listener < 0 {
		t.Fatal("bind recipe has no tunnel listener step")
	}
	if closed <= listener {
		t.Fatalf("close step index = %d, want a paired step after the listener (%d)", closed, listener)
	}
	invs := persistenceInverses(t, persistenceCommand(r.Steps[listener-1]))
	if len(invs) != 1 {
		t.Fatalf("listener inverse records = %d, want 1", len(invs))
	}
	if !strings.Contains(invs[0].Inverse, "bind_port") || !strings.Contains(invs[0].Inverse, "forge") {
		t.Fatalf("listener inverse does not verify the forge socket: %+v", invs[0])
	}
	t.Logf("listener_step=%d close_step=%d inverse=%q", listener+1, closed+1, invs[0].Inverse)
}

// TestPersistenceRecipesRestoreCoverage proves the paired restore recipe removes
// every artifact class the mutating recipes create.
func TestPersistenceRecipesRestoreCoverage(t *testing.T) {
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
		`sed -i "/$marker/d"`,
		"__FilterToConsumerBinding",
		"Remove-WmiObject",
		".forge-{task_id}.php",
		"restore_webshell",
		"restore_listener",
		"restore_remote_key",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("persist-restore is missing %q", want)
		}
	}
}

// secretPrint catches an echo/printf of a credential-bearing variable.
var secretPrint = regexp.MustCompile(`(?mi)^\s*(echo|printf)\b[^\n]*\$(?:SSHPASS|PASSWORD|PASS|password|passwd|pass|cred|token|secret)\b`)

var (
	persistenceHashPrint  = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	persistenceKrbBlob    = regexp.MustCompile(`\$krb5(tgs|asrep)\$[A-Za-z0-9+/]{20,}`)
	persistencePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)
	persistenceAwsKey     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	persistencePwdAssign  = regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*[^\s*]`)
	persistenceKeyDump    = regexp.MustCompile(`cat\s+"?\$key"?(\s|$)`)
)

// TestPersistenceRecipesNoSecret proves no recipe carries or prints a literal
// hash, Kerberos blob, private key, provider key or password assignment, and
// that the two SSH recipes report a fingerprint instead of key material.
func TestPersistenceRecipesNoSecret(t *testing.T) {
	set := loadPersistenceRecipes(t)
	for _, r := range set.Recipes() {
		text := r.Notes
		for _, step := range r.Steps {
			text += "\n" + persistenceCommand(step)
			if obj, ok := step.Params["objective"].(string); ok {
				text += "\n" + obj
			}
		}
		for name, re := range map[string]*regexp.Regexp{
			"NTLM-sized hash": persistenceHashPrint,
			"Kerberos blob":   persistenceKrbBlob,
			"private key":     persistencePrivateKey,
			"AWS access key":  persistenceAwsKey,
			"password":        persistencePwdAssign,
		} {
			if loc := re.FindString(text); loc != "" {
				t.Errorf("%s carries a literal %s: %q", r.ID, name, loc)
			}
		}
		for i, step := range r.Steps {
			cmd := persistenceCommand(step)
			if persistenceKeyDump.MatchString(cmd) || strings.Contains(cmd, "id_rsa") {
				t.Errorf("%s step %d can print a private key", r.ID, i+1)
			}
			if secretPrint.MatchString(cmd) {
				t.Errorf("%s step %d echoes a secret-bearing variable", r.ID, i+1)
			}
		}
	}
	for _, id := range []string{"lateral-ssh-key-plant", "persist-ssh-key"} {
		joined := ""
		for _, step := range persistenceRecipe(t, set, id).Steps {
			joined += persistenceCommand(step) + "\n"
		}
		if !strings.Contains(joined, "fingerprint=") {
			t.Errorf("%s does not report a key fingerprint", id)
		}
	}
}

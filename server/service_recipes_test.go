package server

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// serviceRecipeIDs are the db/NoSQL recipes this ticket owns. The dispatch table
// in service_dispatch_test.go is the single source of truth for the ids; this
// list is the loader-level assertion that each promised file exists and parses.
var serviceRecipeIDs = []string{
	"mssql-xp-cmdshell",
	"mysql-weak-creds",
	"postgres-trust-copy",
	"oracle-default-accounts",
	"redis-unauth-config",
	"mongodb-unauth-dump",
	"elasticsearch-open-api",
}

// serviceRecipeIDsShipped are the pack's pre-existing recipes: the SSH brute
// recipe from ticket 9 and the banner/version follow-up. They are checked for
// existence and a handoff, not for this ticket's step shape.
var serviceRecipeIDsShipped = []string{
	"ssh-brute",
	"banner-exploit-try",
}

// serviceRecipeIDsDocumented is the whole pack contract written into SKILL.md:
// this ticket's seven, the two shipped recipes, and the Windows/misc service
// rows tickets 11 and 12 own. The docs check names every id even before those
// files land, so the pack stays one coherent skill.
var serviceRecipeIDsDocumented = []string{
	"mssql-xp-cmdshell",
	"mysql-weak-creds",
	"postgres-trust-copy",
	"oracle-default-accounts",
	"redis-unauth-config",
	"mongodb-unauth-dump",
	"elasticsearch-open-api",
	"ssh-brute",
	"banner-exploit-try",
	"rdp-spray",
	"smb-null-ms17-010",
	"ldap-anonymous-bind",
	"ftp-anonymous-spray",
	"smtp-relay-enum",
	"vnc-weak-auth",
	"telnet-default-creds",
	"snmp-default-communities",
	"nfs-showmount",
	"docker-api-privileged",
	"k8s-anon-auth",
	"kubelet-anon-exec",
}

// serviceShellTools never need a presence guard: they ship with the worker's
// shell environment. Every other binary a step runs must be named by the guard.
var serviceShellTools = map[string]bool{
	"bash": true, "sh": true, "echo": true, "printf": true, "grep": true,
	"sed": true, "head": true, "tail": true, "cut": true, "tr": true,
	"sort": true, "uniq": true, "wc": true, "mktemp": true, "rm": true,
	"umask": true, "timeout": true, "true": true, "cat": true, "awk": true,
	"xargs": true, "comm": true,
	"for": true, "do": true, "done": true, "if": true, "then": true,
	"else": true, "elif": true, "fi": true, "while": true, "case": true,
	"esac": true,
}

const serviceRecipeMaxStepTimeout = 300

var (
	serviceGuardListRE  = regexp.MustCompile(`for\s+\w+\s+in\s+([^;\n]+);`)
	serviceGuardToolRE  = regexp.MustCompile(`command\s+-v\s+([A-Za-z0-9_.+-]+)`)
	serviceAssignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

func loadServiceRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "service-attack-recipes")
	if err != nil {
		t.Fatalf("load service-attack-recipes: %v", err)
	}
	return set
}

func serviceRecipeByID(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found in service-attack-recipes", id)
	return recipes.Recipe{}
}

func serviceStepCommand(step recipes.Step) string {
	cmd, _ := step.Params["command"].(string)
	return cmd
}

// serviceExecutedBinaries returns the first binary of every executable line so
// the test can prove each invoked tool is covered by the recipe's guard.
func serviceExecutedBinaries(cmd string) []string {
	var out []string
	for _, raw := range strings.Split(cmd, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "", strings.HasPrefix(line, "#"),
			strings.Contains(line, "command -v"), serviceAssignmentRE.MatchString(line):
			continue
		}
		skip := false
		for _, prefix := range []string{"for ", "done", "if ", "fi", "then", "else", "case ", "esac", "while ", "do"} {
			if strings.HasPrefix(line, prefix) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		fields := strings.Fields(line)
		if fields[0] == "timeout" {
			fields = fields[2:]
			if len(fields) == 0 {
				continue
			}
		}
		out = append(out, strings.Trim(fields[0], `'"()`))
	}
	return out
}

// TestServiceAttackRecipesLoad proves every promised recipe id has a file that
// passes the strict schema, placeholder and metadata validation, and that the
// owned recipes carry the guard/discovery/attempt/handoff shape.
func TestServiceAttackRecipesLoad(t *testing.T) {
	set := loadServiceRecipes(t)
	if set.Len() < len(serviceRecipeIDs) {
		t.Fatalf("loaded %d recipes, want at least %d", set.Len(), len(serviceRecipeIDs))
	}
	for _, id := range serviceRecipeIDs {
		r := serviceRecipeByID(t, set, id)
		if len(r.Steps) < 4 {
			t.Errorf("%s: %d steps, want a guard, discovery, attempt and handoff", id, len(r.Steps))
		}
		t.Logf("recipe=%s steps=%d noise=%d reversible=%v", r.ID, len(r.Steps), r.Noise, r.Reversible)
		for i, step := range r.Steps {
			t.Logf("  step %d tool=%s transport=%s timeout=%ds needs_llm=%t",
				i+1, step.Tool, step.Transport, step.TimeoutSeconds, step.NeedsLLM != nil && *step.NeedsLLM)
		}
	}
	for _, id := range serviceRecipeIDsShipped {
		r := serviceRecipeByID(t, set, id)
		t.Logf("shipped recipe=%s steps=%d", r.ID, len(r.Steps))
	}
}

// TestServiceAttackRecipeGuardCoversTools proves the guard step names every
// binary the later steps invoke, that each step re-checks its own binary before
// use, and that a missing binary skips cleanly with exit 0.
func TestServiceAttackRecipeGuardCoversTools(t *testing.T) {
	set := loadServiceRecipes(t)
	for _, id := range serviceRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := serviceRecipeByID(t, set, id)
			guardStep := r.Steps[0]
			if guardStep.Tool != "bash" {
				t.Fatalf("guard step tool = %q, want bash", guardStep.Tool)
			}
			if guardStep.NeedsLLM == nil || *guardStep.NeedsLLM {
				t.Fatal("guard step must set needs_llm: false")
			}
			guardCmd := serviceStepCommand(guardStep)
			m := serviceGuardListRE.FindStringSubmatch(guardCmd)
			if m == nil {
				t.Fatalf("guard step has no `for ... in ...; do` tool list:\n%s", guardCmd)
			}
			guarded := map[string]bool{}
			for _, name := range strings.Fields(m[1]) {
				guarded[name] = true
			}
			if len(guarded) == 0 {
				t.Fatal("guard step declares no binaries")
			}
			if !strings.Contains(guardCmd, "skip="+id) || !strings.Contains(guardCmd, "exit 0") {
				t.Errorf("guard step does not skip cleanly with skip=%s and exit 0", id)
			}

			used := map[string]bool{}
			for i, step := range r.Steps {
				if step.Tool != "bash" {
					t.Errorf("step %d tool = %q, want bash", i+1, step.Tool)
					continue
				}
				if step.NeedsLLM != nil && *step.NeedsLLM {
					continue
				}
				cmd := serviceStepCommand(step)
				if i > 0 && (!strings.Contains(cmd, "command -v") || !strings.Contains(cmd, "exit 0")) {
					t.Errorf("step %d has no binary-presence skip guard", i+1)
				}
				for _, match := range serviceGuardToolRE.FindAllStringSubmatch(cmd, -1) {
					if !guarded[match[1]] {
						t.Errorf("step %d checks %q, which the recipe guard does not list", i+1, match[1])
					}
					used[match[1]] = true
				}
				for _, binary := range serviceExecutedBinaries(cmd) {
					if serviceShellTools[binary] {
						continue
					}
					if !guarded[binary] {
						t.Errorf("step %d runs %q, which the recipe guard does not list", i+1, binary)
					}
				}
			}
			for tool := range guarded {
				if !used[tool] {
					t.Errorf("guard lists %q but no later step checks it before use", tool)
				}
			}
			t.Logf("%s guarded=%v", id, guarded)
		})
	}
}

// TestServiceAttackRecipeBounds proves no step exceeds the pack's per-step
// timeout cap and that every owned recipe ends in a planner handoff.
func TestServiceAttackRecipeBounds(t *testing.T) {
	set := loadServiceRecipes(t)
	for _, id := range append(append([]string{}, serviceRecipeIDs...), serviceRecipeIDsShipped...) {
		r := serviceRecipeByID(t, set, id)
		for i, step := range r.Steps {
			if step.TimeoutSeconds < recipes.MinTimeoutSeconds || step.TimeoutSeconds > serviceRecipeMaxStepTimeout {
				t.Errorf("%s step %d timeout %ds, want %d..%d", id, i+1, step.TimeoutSeconds,
					recipes.MinTimeoutSeconds, serviceRecipeMaxStepTimeout)
			}
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
			continue
		}
		if last.TimeoutSeconds > 5 {
			t.Errorf("%s: handoff step timeout %ds, want a no-op bound", id, last.TimeoutSeconds)
		}
	}
}

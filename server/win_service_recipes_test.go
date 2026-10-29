package server

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"forge/agent/recipes"
	"gopkg.in/yaml.v3"
)

// winServiceRecipes covers the Phase 3 RDP/SMB/LDAP rows of ticket 11. The
// recipes are structural documents: these tests prove the strict loader accepts
// them, every tool has a presence guard and a clean skip path, the MS17-010 and
// BlueKeep checks stay non-exploiting, and every credential attempt is bounded
// by lockout-aware throttle parameters.
type winServiceStep struct {
	Tool            string         `yaml:"tool"`
	Params          map[string]any `yaml:"params"`
	NeedsLLM        *bool          `yaml:"needs_llm"`
	TimeoutSeconds  int            `yaml:"timeout_seconds"`
	ContinueOnError bool           `yaml:"continue_on_error"`
	Transport       string         `yaml:"transport"`
}

type winServiceRecipe struct {
	ID    string           `yaml:"id"`
	Notes string           `yaml:"notes"`
	Vars  []string         `yaml:"vars"`
	Steps []winServiceStep `yaml:"steps"`
}

type winServiceCase struct {
	File  string
	ID    string
	Guard string
	Spray bool
}

var winServiceCases = []winServiceCase{
	{"rdp-spray.yaml", "rdp-spray", "xfreerdp", true},
	{"smb-null-ms17-010.yaml", "smb-null-ms17-010", "enum4linux-ng", false},
	{"ldap-anonymous-bind.yaml", "ldap-anonymous-bind", "ldapsearch", false},
}

func winServiceRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed; cannot locate repo root")
	}
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", root, err)
	}
	return root
}

func loadWinServiceRecipe(t *testing.T, file string) winServiceRecipe {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	var recipe winServiceRecipe
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&recipe); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	return recipe
}

func winServiceCommands(recipe winServiceRecipe) []string {
	var out []string
	for _, step := range recipe.Steps {
		if command, ok := step.Params["command"].(string); ok {
			out = append(out, command)
		}
	}
	return out
}

func winServiceStepCommand(t *testing.T, step winServiceStep, index int) string {
	t.Helper()
	command, _ := step.Params["command"].(string)
	if strings.TrimSpace(command) == "" {
		t.Fatalf("step %d has no command", index+1)
	}
	return command
}

func winServiceInt(t *testing.T, params map[string]any, key string) (int, bool) {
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

// TestWinServiceRecipesSchema loads the pack through the real recipe validator
// and checks the shape every service-attack recipe must keep.
func TestWinServiceRecipesSchema(t *testing.T) {
	root := winServiceRepoRoot(t)
	set, err := recipes.LoadSkill(filepath.Join(root, "skills"), "service-attack-recipes")
	if err != nil {
		t.Fatalf("LoadSkill(service-attack-recipes): %v", err)
	}
	loaded := map[string]bool{}
	for _, recipe := range set.Recipes() {
		loaded[recipe.ID] = true
	}

	for _, tc := range winServiceCases {
		t.Run(tc.ID, func(t *testing.T) {
			path := filepath.Join(root, "skills", "service-attack-recipes", "recipes", tc.File)
			recipe := loadWinServiceRecipe(t, path)

			if recipe.ID != tc.ID {
				t.Fatalf("id = %q, want %q", recipe.ID, tc.ID)
			}
			if !loaded[tc.ID] {
				t.Fatalf("%s did not load through the strict recipe validator", tc.ID)
			}
			if strings.TrimSpace(recipe.Notes) == "" {
				t.Fatal("notes is empty")
			}
			if len(recipe.Steps) < 2 {
				t.Fatalf("steps = %d, want a guard plus work plus a handoff", len(recipe.Steps))
			}

			guard := winServiceStepCommand(t, recipe.Steps[0], 0)
			guardedList := regexp.MustCompile(`for\s+b\s+in\s+([^;\n]+);`).FindStringSubmatch(guard)
			if guardedList == nil {
				t.Fatalf("guard step has no `for b in ...;` tool list:\n%s", guard)
			}
			guarded := map[string]bool{}
			for _, name := range strings.Fields(guardedList[1]) {
				guarded[name] = true
			}
			if !guarded["bash"] || !guarded[tc.Guard] {
				t.Errorf("guard list %v must include bash and %q", guarded, tc.Guard)
			}
			if !strings.Contains(guard, "command -v") || !strings.Contains(guard, "absent") || !strings.Contains(guard, "exit 0") {
				t.Errorf("guard step has no clean skip path:\n%s", guard)
			}

			for i, step := range recipe.Steps {
				if step.NeedsLLM == nil {
					t.Errorf("step %d must set needs_llm explicitly", i+1)
					continue
				}
				if step.TimeoutSeconds <= 0 || step.TimeoutSeconds > recipes.MaxTimeoutSeconds {
					t.Errorf("step %d timeout_seconds = %d, want 1..%d", i+1, step.TimeoutSeconds, recipes.MaxTimeoutSeconds)
				}
				if *step.NeedsLLM {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(step.Tool), "bash") {
					t.Errorf("step %d tool = %q, want bash", i+1, step.Tool)
				}
				command := winServiceStepCommand(t, step, i)
				if regexp.MustCompile(`(?i)(^|[;&|\n]\s*)eval\s`).MatchString(command) {
					t.Errorf("step %d uses eval; commands must be plain and non-evaluated", i+1)
				}
				if !strings.Contains(step.Transport, "proxy") {
					t.Errorf("step %d transport = %q, want proxy for a network-reaching step", i+1, step.Transport)
				}
			}

			last := recipe.Steps[len(recipe.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatal("last step must hand off to the planner")
			}
		})
	}
}

// TestWinServiceRecipeThrottle proves every credential attempt carries
// lockout-aware bounds: small concurrency, an inter-attempt delay, a hard
// attempt cap and a stop condition for repeated failures. The numbers are
// asserted both in the structured params and in the shell that enforces them.
func TestWinServiceRecipeThrottle(t *testing.T) {
	root := winServiceRepoRoot(t)
	sprayRecipes := 0

	for _, tc := range winServiceCases {
		t.Run(tc.ID, func(t *testing.T) {
			path := filepath.Join(root, "skills", "service-attack-recipes", "recipes", tc.File)
			recipe := loadWinServiceRecipe(t, path)

			for i, step := range recipe.Steps {
				maxAttempts, bounded := winServiceInt(t, step.Params, "max_attempts")
				if !bounded {
					continue
				}
				command := winServiceStepCommand(t, step, i)

				if maxAttempts < 1 || maxAttempts > 10 {
					t.Errorf("max_attempts = %d, want 1..10", maxAttempts)
				}
				if threads, ok := winServiceInt(t, step.Params, "threads"); ok {
					if threads < 1 || threads > 2 {
						t.Errorf("threads = %d, want 1..2 (lockout-safe concurrency)", threads)
					}
					if !strings.Contains(command, "threads="+strconv.Itoa(threads)) {
						t.Errorf("shell does not enforce threads=%d", threads)
					}
				}
				if delay, ok := winServiceInt(t, step.Params, "delay_seconds"); ok {
					if delay < 1 {
						t.Errorf("delay_seconds = %d, want >= 1", delay)
					}
					if !strings.Contains(command, "delay_seconds="+strconv.Itoa(delay)) {
						t.Errorf("shell does not enforce delay_seconds=%d", delay)
					}
				}
				if stop, ok := winServiceInt(t, step.Params, "stop_after_failures"); ok {
					if stop < 1 || stop > maxAttempts {
						t.Errorf("stop_after_failures = %d, want 1..max_attempts(%d)", stop, maxAttempts)
					}
					if !strings.Contains(command, "stop_after_failures="+strconv.Itoa(stop)) {
						t.Errorf("shell does not enforce stop_after_failures=%d", stop)
					}
				}
				if !strings.Contains(command, "max_attempts="+strconv.Itoa(maxAttempts)) {
					t.Errorf("shell does not enforce max_attempts=%d", maxAttempts)
				}
				if !strings.Contains(command, "timeout ") {
					t.Error("credential step is not wrapped in timeout")
				}
				if maxAttempts > 1 && !strings.Contains(command, "break") {
					t.Error("credential step has no stop condition")
				}

				if tc.Spray {
					sprayRecipes++
					if !strings.Contains(command, "sleep ") {
						t.Error("spray has no inter-attempt delay")
					}
					if !strings.Contains(command, "spray_stopped=") {
						t.Error("spray has no repeated-failure stop marker")
					}
					if !strings.Contains(command, "masked") {
						t.Error("spray does not mask attempted passwords")
					}
				}
			}

			if tc.Spray {
				if len(recipe.Steps) < 3 {
					return
				}
				if threads, ok := winServiceInt(t, recipe.Steps[2].Params, "threads"); !ok || threads != 1 {
					t.Fatalf("spray step threads = %v, want exactly 1", threads)
				}
				if _, ok := winServiceInt(t, recipe.Steps[2].Params, "delay_seconds"); !ok {
					t.Fatal("spray step has no delay_seconds")
				}
				if _, ok := winServiceInt(t, recipe.Steps[2].Params, "stop_after_failures"); !ok {
					t.Fatal("spray step has no stop_after_failures")
				}
			}
		})
	}

	if sprayRecipes == 0 {
		t.Fatal("no spray recipe with bounded throttle params found")
	}
}

// TestWinServiceRecipesNonExploiting pins the vulnerability checks to
// detection-only tools: the MS17-010/BlueKeep steps read posture and version,
// they never launch an exploit module.
func TestWinServiceRecipesNonExploiting(t *testing.T) {
	root := winServiceRepoRoot(t)

	expect := map[string][]string{
		"rdp-spray.yaml":           {"rdp-enum-encryption", "non_exploiting"},
		"smb-null-ms17-010.yaml":   {"smb-vuln-ms17-010", "non_exploiting"},
		"ldap-anonymous-bind.yaml": {"ldapsearch -x", "anonymous_bind"},
	}
	banned := []string{"msfconsole", "msfvenom", "cve_2019_0708", "exploit/windows", "auxiliary/scanner/rdp"}

	for _, tc := range winServiceCases {
		t.Run(tc.ID, func(t *testing.T) {
			path := filepath.Join(root, "skills", "service-attack-recipes", "recipes", tc.File)
			recipe := loadWinServiceRecipe(t, path)
			joined := strings.Join(winServiceCommands(recipe), "\n")
			for _, want := range expect[tc.File] {
				if !strings.Contains(joined, want) {
					t.Errorf("commands do not contain %q", want)
				}
			}
			for _, bad := range banned {
				if strings.Contains(strings.ToLower(joined), bad) {
					t.Errorf("commands contain exploit tooling %q; the check must be non-exploiting", bad)
				}
			}
		})
	}
}

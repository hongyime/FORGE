package recipes

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var executablePacks = map[string]string{
	"evasion-recipes":              "evasion-ua-rotation-probe",
	"edr-interference-recipes":     "edr-process-inventory",
	"sandbox-detection-recipes":    "sandbox-artifact-fingerprint",
	"payload-generation-recipes":   "payload-elf-stager-build",
	"credential-export-recipes":    "credential-store-inventory",
	"privilege-escalation-recipes": "privesc-sudo-suid-posture",
	"tunneling-recipes":            "tunneling-egress-capability",
	"service-enum-recipes":         "nmap-service-enum",
	"web-discovery-recipes":        "ffuf-content-discovery",
	"dns-intel-recipes":            "crtsh-subdomain-discovery",
	"url-intel-recipes":            "wayback-url-harvest",
}

// taskBoundPacks are the packs that must run every step to completion without
// a planner handoff and without an approval step. The task's invoker is the
// only gate; the recipes themselves are deterministic and LLM-free.
var taskBoundPacks = map[string][]string{
	"evasion-edr-recipes": {
		"telemetry-suppression-auditd-stop",
		"edr-interference-outbound-telemetry-drop",
	},
	"sandbox-payload-recipes": {
		"sandbox-probe",
	},
}

func packSets(t *testing.T) map[string]*Set {
	t.Helper()
	sets, err := Scan(filepath.Join("..", "..", "skills"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return sets
}

func mustRecipe(t *testing.T, set *Set, id string) Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found", id)
	return Recipe{}
}

func TestEveryPackHasAnExecutableMechanismRecipe(t *testing.T) {
	sets := packSets(t)
	for pack, id := range executablePacks {
		set := sets[pack]
		if set == nil {
			t.Fatalf("%s: no recipes loaded", pack)
		}
		if set.Len() < 2 {
			t.Errorf("%s: want baseline + executable recipe, got %d", pack, set.Len())
		}
		r := mustRecipe(t, set, id)
		executable := 0
		for _, step := range r.Steps {
			if step.NeedsLLM == nil {
				t.Fatalf("%s: step %q must set needs_llm explicitly", id, step.Tool)
			}
			if *step.NeedsLLM {
				continue
			}
			if strings.ToLower(strings.TrimSpace(step.Tool)) != "bash" {
				t.Errorf("%s: executable step uses %q, want the guard-gated bash tool", id, step.Tool)
			}
			if v, ok := step.Params["command"].(string); !ok || strings.TrimSpace(v) == "" {
				t.Errorf("%s: executable step has no command", id)
			}
			executable++
		}
		if executable == 0 {
			t.Errorf("%s: no executable step", id)
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
		}
		low := strings.ToLower(r.Notes)
		for _, banned := range []string{
			"read-only",
			"executes nothing",
			"no bypass is executed",
			"generates, downloads, and executes nothing",
			"reads, exports, and transmits no credential material",
			"starts no listener",
			"stops nothing",
		} {
			if strings.Contains(low, banned) {
				t.Errorf("%s: notes still claim read-only behaviour (%q)", id, banned)
			}
		}
	}
}

type recordingInvoker struct {
	calls  []string
	denyAt int
}

func (r *recordingInvoker) Call(_ context.Context, tool string, _ map[string]any) (string, error) {
	r.calls = append(r.calls, tool)
	if r.denyAt > 0 && len(r.calls) == r.denyAt {
		return "", errors.New("guard: denied by approval gate")
	}
	return "ok", nil
}

type passthroughTransport struct{ inv ToolInvoker }

func (p passthroughTransport) Run(ctx context.Context, command string) (string, error) {
	return p.inv.Call(ctx, "bash", map[string]any{"command": command})
}

func TestExecutableRecipesRunDeterministicallyWithEvidence(t *testing.T) {
	sets := packSets(t)
	vars := map[string]any{
		"url": "https://example.test/", "domain": "example.test",
		"host": "example.test", "task_id": "task-fixture",
	}
	for pack, id := range executablePacks {
		r := mustRecipe(t, sets[pack], id)
		inv := &recordingInvoker{}
		res, err := RunWithTransport(context.Background(), inv, passthroughTransport{inv}, r, vars)
		if err != nil {
			t.Errorf("%s: Run: %v", id, err)
			continue
		}
		if res.LLMCalls != 0 {
			t.Errorf("%s: llm_calls = %d, want 0", id, res.LLMCalls)
		}
		if !res.Handoff {
			t.Errorf("%s: want planner handoff, got %+v", id, res)
		}
		wantExec := len(r.Steps) - 1
		if len(res.Steps) != wantExec || len(inv.calls) != wantExec {
			t.Errorf("%s: %d step records / %d calls, want %d", id, len(res.Steps), len(inv.calls), wantExec)
		}
		for i, rec := range res.Steps {
			if !rec.OK || rec.Tool != "bash" {
				t.Errorf("%s: step %d = %+v, want an ok bash call", id, i, rec)
			}
		}
	}
}

func TestExecutableRecipeGuardDenialAborts(t *testing.T) {
	sets := packSets(t)
	r := mustRecipe(t, sets["evasion-recipes"], "evasion-ua-rotation-probe")
	inv := &recordingInvoker{denyAt: 1}
	res, err := Run(context.Background(), inv, r, map[string]any{
		"url": "https://example.test/", "domain": "example.test", "host": "example.test",
	})
	if err == nil {
		t.Fatal("want a guard denial to abort the run")
	}
	if !strings.Contains(err.Error(), "guard") {
		t.Fatalf("error = %v, want the guard denial", err)
	}
	if len(res.Steps) != 1 || res.Steps[0].OK {
		t.Fatalf("want one failed step record, got %+v", res.Steps)
	}
	if len(inv.calls) != 1 {
		t.Fatalf("%d tool calls, want abort after the first", len(inv.calls))
	}
	if res.Handoff {
		t.Fatal("a denied step must not hand off")
	}
}

func TestTaskBoundRecipesRunWithoutApprovalGate(t *testing.T) {
	sets := packSets(t)
	vars := map[string]any{"host": "host.example.test"}
	for pack, ids := range taskBoundPacks {
		set := sets[pack]
		if set == nil {
			t.Fatalf("%s: no recipes loaded", pack)
		}
		for _, id := range ids {
			r := mustRecipe(t, set, id)
			authorized := false
			for _, state := range r.Match.PriorState {
				if state == "target-authorization-confirmed" {
					authorized = true
				}
			}
			if !authorized {
				t.Errorf("%s: prior_state must require target-authorization-confirmed", id)
			}
			for i, step := range r.Steps {
				if step.NeedsLLM == nil {
					t.Fatalf("%s: step %d must set needs_llm explicitly", id, i+1)
				}
				if *step.NeedsLLM {
					t.Errorf("%s: step %d sets needs_llm; the pack is deterministic", id, i+1)
				}
				if step.TimeoutSeconds < MinTimeoutSeconds || step.TimeoutSeconds > MaxTimeoutSeconds {
					t.Errorf("%s: step %d timeout %d out of range", id, i+1, step.TimeoutSeconds)
				}
				if strings.ToLower(strings.TrimSpace(step.Tool)) != "bash" {
					t.Errorf("%s: step %d tool=%q, want bash", id, i+1, step.Tool)
				}
			}
			inv := &recordingInvoker{}
			res, err := RunWithTransport(context.Background(), inv, passthroughTransport{inv}, r, vars)
			if err != nil {
				t.Errorf("%s: Run: %v", id, err)
				continue
			}
			if res.LLMCalls != 0 || res.Handoff {
				t.Errorf("%s: llm_calls=%d handoff=%v, want 0/false", id, res.LLMCalls, res.Handoff)
			}
			if len(res.Steps) != len(r.Steps) || len(inv.calls) != len(r.Steps) {
				t.Errorf("%s: %d step records / %d calls, want %d", id, len(res.Steps), len(inv.calls), len(r.Steps))
			}
			for i, rec := range res.Steps {
				if !rec.OK || rec.Tool != "bash" {
					t.Errorf("%s: step %d = %+v, want an ok bash call", id, i, rec)
				}
			}
		}
	}
}

type blockingInvoker struct{}

func (blockingInvoker) Call(ctx context.Context, _ string, _ map[string]any) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestTaskBoundRecipeTimeoutsBoundExecution(t *testing.T) {
	sets := packSets(t)
	r := mustRecipe(t, sets["evasion-edr-recipes"], "telemetry-suppression-auditd-stop")
	// Shorten the declared bounds so the test runs in seconds; the runner's
	// per-step deadline mechanism is the same one production uses.
	for i := range r.Steps {
		r.Steps[i].TimeoutSeconds = 1
		r.Steps[i].ContinueOnError = false
	}
	block := blockingInvoker{}
	start := time.Now()
	_, err := RunWithTransport(context.Background(), block, passthroughTransport{block}, r, map[string]any{"host": "host.example.test"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("want the step timeout to abort the run")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("run took %s; a 1s step timeout must bound it", elapsed)
	}
}

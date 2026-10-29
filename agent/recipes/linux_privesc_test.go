package recipes

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// linuxPrivescRecipeIDs is the declared Linux recipe set. The Windows tickets own
// their own ids; this test only pins the linux-* half.
var linuxPrivescTechniqueIDs = []string{
	"linux-suid-gtfobins",
	"linux-sudo-misconfig",
	"linux-capabilities",
	"linux-cron-writable",
	"linux-path-hijack",
	"linux-kernel-cve",
	"linux-container-escape",
}

var linuxPrivescRecipeIDs = []string{
	"linux-privesc-surface",
	"linux-linpeas-enumerate",
	"linux-suid-gtfobins",
	"linux-sudo-misconfig",
	"linux-capabilities",
	"linux-cron-writable",
	"linux-path-hijack",
	"linux-kernel-cve",
	"linux-container-escape",
}

func linuxPrivescSet(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "privesc-recipes")
	if err != nil {
		t.Fatalf("LoadSkill privesc-recipes: %v", err)
	}
	return set
}

// TestLinuxPrivescRecipeWiring pins the step shape: read-only bash discovery on
// the target, then exactly one planner handoff carrying an objective.
func TestLinuxPrivescRecipeWiring(t *testing.T) {
	set := linuxPrivescSet(t)
	for _, id := range linuxPrivescRecipeIDs {
		r := mustRecipe(t, set, id)
		if !strings.HasPrefix(r.ID, "linux-") {
			t.Errorf("%s: linux recipe id must start with linux-", r.ID)
		}
		if len(r.Steps) < 2 {
			t.Errorf("%s: want discovery plus handoff, got %d steps", id, len(r.Steps))
		}
		for i, step := range r.Steps[:len(r.Steps)-1] {
			if step.NeedsLLM == nil || *step.NeedsLLM {
				t.Errorf("%s: step %d must be an executable discovery step", id, i+1)
			}
			if strings.ToLower(strings.TrimSpace(step.Tool)) != "bash" {
				t.Errorf("%s: step %d tool = %q, want bash", id, i+1, step.Tool)
			}
			if step.Transport != TransportTarget {
				t.Errorf("%s: step %d transport = %q, want target", id, i+1, step.Transport)
			}
			if step.TimeoutSeconds < MinTimeoutSeconds || step.TimeoutSeconds > MaxTimeoutSeconds {
				t.Errorf("%s: step %d timeout %d out of range", id, i+1, step.TimeoutSeconds)
			}
			if cmd, _ := step.Params["command"].(string); strings.TrimSpace(cmd) == "" {
				t.Errorf("%s: step %d has no command", id, i+1)
			}
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
		}
		if obj, _ := last.Params["objective"].(string); strings.TrimSpace(obj) == "" {
			t.Errorf("%s: handoff step has no objective", id)
		}
	}
	for _, id := range linuxPrivescTechniqueIDs {
		r := mustRecipe(t, set, id)
		last := r.Steps[len(r.Steps)-1]
		if v, _ := last.Params["payload"].(string); strings.TrimSpace(v) == "" {
			t.Errorf("%s: handoff step has no explicit payload", id)
		}
		if v, _ := last.Params["inverse"].(string); strings.TrimSpace(v) == "" {
			t.Errorf("%s: handoff step has no recorded inverse", id)
		}
	}
}

// TestLinuxPrivescRecipesRunDeterministically proves every declared linux
// recipe resolves its placeholders, runs only its discovery steps, and stops at
// the handoff with zero LLM calls.
func TestLinuxPrivescRecipesRunDeterministically(t *testing.T) {
	set := linuxPrivescSet(t)
	vars := map[string]any{"host": "host.example.test"}
	for _, id := range linuxPrivescRecipeIDs {
		r := mustRecipe(t, set, id)
		inv := &recordingInvoker{}
		res, err := RunWithTransport(context.Background(), inv, passthroughTransport{inv}, r, vars)
		if err != nil {
			t.Errorf("%s: Run: %v", id, err)
			continue
		}
		if res.LLMCalls != 0 || !res.Handoff {
			t.Errorf("%s: llm_calls=%d handoff=%v, want 0/true", id, res.LLMCalls, res.Handoff)
		}
		if want := len(r.Steps) - 1; len(res.Steps) != want || len(inv.calls) != want {
			t.Errorf("%s: %d step records / %d calls, want %d", id, len(res.Steps), len(inv.calls), want)
		}
	}
}

// TestLinuxPrivescPayloadWiring proves the linpeas wrapper is uploaded as text
// from the recipe, matches the checked-in payload file byte for byte, and that
// no linpeas binary is bundled in the repository.
func TestLinuxPrivescPayloadWiring(t *testing.T) {
	repo := repoRoot(t)
	payloadPath := filepath.Join(repo, "skills", "privesc-recipes", "payloads", "linux", "linpeas-run.sh")
	payload, err := os.ReadFile(payloadPath)
	if err != nil {
		t.Fatalf("read payload %s: %v", payloadPath, err)
	}
	if bytes.HasPrefix(payload, []byte("\x7fELF")) {
		t.Fatal("payload is an ELF binary; the wrapper must stay text-only")
	}

	r := mustRecipe(t, linuxPrivescSet(t), "linux-linpeas-enumerate")
	upload, _ := r.Steps[0].Params["command"].(string)
	const marker = "printf '%s' '"
	start := strings.Index(upload, marker)
	if start < 0 {
		t.Fatal("upload step does not embed the payload")
	}
	start += len(marker)
	end := strings.Index(upload[start:], "' | base64 -d")
	if end < 0 {
		t.Fatal("upload step does not base64-decode the payload")
	}
	decoded, err := base64.StdEncoding.DecodeString(upload[start : start+end])
	if err != nil {
		t.Fatalf("decode embedded payload: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatal("embedded payload differs from skills/privesc-recipes/payloads/linux/linpeas-run.sh")
	}
	if !strings.Contains(upload, "chmod 0700 /tmp/forge/linpeas-run.sh") {
		t.Error("upload step does not restrict the wrapper to 0700")
	}
	cleanup, _ := r.Steps[2].Params["command"].(string)
	if !strings.Contains(cleanup, "rm -f /tmp/forge/linpeas-run.sh") {
		t.Error("cleanup step does not remove the uploaded wrapper")
	}

	// A linpeas binary must never be bundled: only the text wrapper may carry
	// the name under the skill tree.
	err = filepath.Walk(filepath.Join(repo, "skills", "privesc-recipes"), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() || !strings.Contains(strings.ToLower(info.Name()), "linpeas") {
			return walkErr
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.HasPrefix(body, []byte("\x7fELF")) || bytes.HasPrefix(body, []byte("MZ")) {
			t.Errorf("bundled binary at %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk payload tree: %v", err)
	}
}

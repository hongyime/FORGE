package recipes

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// realBashInvoker runs the recipe's bash step for real. The sandbox probe is
// designed to read a fixture tree through PROBE_ROOT, so these tests are
// deterministic without depending on the host's real /proc or /sys.
type realBashInvoker struct{}

func (realBashInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	if strings.ToLower(strings.TrimSpace(tool)) != "bash" {
		return "", fmt.Errorf("unexpected tool %q", tool)
	}
	command, _ := params["command"].(string)
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("empty command")
	}
	out, err := exec.CommandContext(ctx, "bash", "-c", command).CombinedOutput()
	return string(out), err
}

func loadSandboxPack(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "sandbox-payload-recipes")
	if err != nil {
		t.Fatalf("LoadSkill: %v", err)
	}
	return set
}

func mustSandboxRecipe(t *testing.T) Recipe {
	t.Helper()
	set := loadSandboxPack(t)
	for _, r := range set.Recipes() {
		if r.ID == "sandbox-probe" {
			return r
		}
	}
	t.Fatal("recipe sandbox-probe not found")
	return Recipe{}
}

func writeProbeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// sandboxFixture plants the artifacts a container/VM analysis environment
// leaves behind.
func sandboxFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeProbeFile(t, root, ".dockerenv", "")
	writeProbeFile(t, root, "proc/1/cgroup", "0::/docker/abcdef\n")
	writeProbeFile(t, root, "proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu hypervisor vmx\n")
	writeProbeFile(t, root, "proc/uptime", "120.50 900.00\n")
	writeProbeFile(t, root, "sys/class/dmi/id/product_name", "VirtualBox\n")
	writeProbeFile(t, root, "sys/class/dmi/id/sys_vendor", "innotek GmbH\n")
	writeProbeFile(t, root, "sys/class/net/eth0/address", "08:00:27:aa:bb:cc\n")
	return root
}

func TestSandboxProbeRecipeShape(t *testing.T) {
	r := mustSandboxRecipe(t)
	authorized := false
	for _, state := range r.Match.PriorState {
		if state == "target-authorization-confirmed" {
			authorized = true
		}
	}
	if !authorized {
		t.Fatal("prior_state must require target-authorization-confirmed")
	}
	if len(r.Steps) == 0 {
		t.Fatal("recipe has no steps")
	}
	for i, step := range r.Steps {
		if step.NeedsLLM == nil || *step.NeedsLLM {
			t.Errorf("step %d must be deterministic (needs_llm: false)", i+1)
		}
		if strings.ToLower(strings.TrimSpace(step.Tool)) != "bash" {
			t.Errorf("step %d tool = %q, want bash", i+1, step.Tool)
		}
		if step.TimeoutSeconds < MinTimeoutSeconds || step.TimeoutSeconds > MaxTimeoutSeconds {
			t.Errorf("step %d timeout %d out of range", i+1, step.TimeoutSeconds)
		}
		cmd, _ := step.Params["command"].(string)
		for _, want := range []string{"sandbox_detected=", "sandbox_threshold=", "check="} {
			if !strings.Contains(cmd, want) {
				t.Errorf("step %d command is missing %q", i+1, want)
			}
		}
	}
}

func TestSandboxProbeReturnsDeterministicVerdict(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	r := mustSandboxRecipe(t)

	run := func(root string) string {
		t.Helper()
		t.Setenv("PROBE_ROOT", root)
		res, err := RunWithTransport(context.Background(), realBashInvoker{}, nil, r, map[string]any{})
		if err != nil {
			t.Fatalf("RunWithTransport: %v (%+v)", err, res)
		}
		if res.Handoff || res.LLMCalls != 0 || len(res.Steps) != 1 {
			t.Fatalf("result = %+v, want one deterministic step and no handoff", res)
		}
		return res.Steps[0].Output
	}

	cases := []struct {
		name string
		root string
		want string
	}{
		{"sandbox artifacts", sandboxFixture(t), "sandbox_detected=yes"},
		{"real-looking host", t.TempDir(), "sandbox_detected=no"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := run(tc.root)
			second := run(tc.root)
			if first != second {
				t.Fatalf("verdict is not deterministic:\n--- first ---\n%s\n--- second ---\n%s", first, second)
			}
			if !strings.Contains(first, tc.want) {
				t.Fatalf("output does not contain %q:\n%s", tc.want, first)
			}
			if got := strings.Count(first, "check="); got != 7 {
				t.Fatalf("evidence lines = %d, want 7:\n%s", got, first)
			}
			if !strings.Contains(first, "sandbox_threshold=3") {
				t.Fatalf("missing threshold:\n%s", first)
			}
		})
	}
}

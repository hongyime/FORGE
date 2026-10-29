package recipes

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var k8sRecipeIDs = []string{
	"k8s-secret-read",
	"k8s-sa-token-theft",
	"k8s-token-request",
	"k8s-escape-privileged",
	"k8s-escape-hostpath",
	"k8s-escape-hostpid",
	"k8s-escape-capsysadmin",
	"k8s-escape-docker-socket",
	"k8s-kubelet-exec",
	"k8s-kubelet-readonly",
	"k8s-etcd-unauth",
	"k8s-dashboard-exposure",
	"k8s-admission-webhook-persistence",
	"k8s-workload-persistence",
	"k8s-metadata-cloud-creds",
}

var k8sStateChangingIDs = []string{
	"k8s-token-request",
	"k8s-escape-privileged",
	"k8s-escape-hostpath",
	"k8s-escape-hostpid",
	"k8s-escape-capsysadmin",
	"k8s-escape-docker-socket",
	"k8s-admission-webhook-persistence",
	"k8s-workload-persistence",
}

func loadK8sPack(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-k8s")
	if err != nil {
		t.Fatalf("load cloud-recipes-k8s: %v", err)
	}
	return set
}

func k8sReplace(command string) string {
	return strings.NewReplacer(
		"{namespace}", "forge-ns",
		"{pod}", "forge-pod",
		"{container}", "forge",
		"{secret_name}", "forge-secret",
		"{service_account}", "forge-sa",
		"{host}", "127.0.0.1",
		"{port}", "6443",
		"{dashboard_url}", "https://127.0.0.1:8443",
		"{webhook_name}", "forge-hook",
		"{workload_name}", "forge-workload",
		"{task_id}", "1",
	).Replace(command)
}

func k8sRunStep(t *testing.T, command string, env []string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bash, "-c", k8sReplace(command))
	c.Env = env
	out, runErr := c.CombinedOutput()
	return string(out), runErr
}

func k8sStepCommand(t *testing.T, step Step) string {
	t.Helper()
	command, _ := step.Params["command"].(string)
	if strings.TrimSpace(command) == "" {
		t.Fatalf("step %q has no command", step.Tool)
	}
	return command
}

// TestK8sRecipesLoad proves every promised recipe is present, passes the schema,
// guards its binaries, and ends in a planner handoff.
func TestK8sRecipesLoad(t *testing.T) {
	set := loadK8sPack(t)
	if set.Len() != len(k8sRecipeIDs) {
		t.Fatalf("recipes = %d, want %d", set.Len(), len(k8sRecipeIDs))
	}
	for _, id := range k8sRecipeIDs {
		r := mustRecipe(t, set, id)
		if strings.TrimSpace(r.Notes) == "" {
			t.Fatalf("%s: notes are empty", id)
		}
		if len(r.Steps) < 2 {
			t.Fatalf("%s: steps = %d, want at least probe + handoff", id, len(r.Steps))
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Fatalf("%s: last step must hand off to the planner", id)
		}
		for i, step := range r.Steps {
			if step.NeedsLLM == nil {
				t.Fatalf("%s step %d: needs_llm is missing", id, i+1)
			}
			if *step.NeedsLLM {
				continue
			}
			if step.Tool != "bash" {
				t.Fatalf("%s step %d: tool = %q, want bash", id, i+1, step.Tool)
			}
			command := k8sStepCommand(t, step)
			if !strings.Contains(command, "command -v") || !strings.Contains(command, "exit 0") {
				t.Fatalf("%s step %d: no binary-presence guard with a clean skip", id, i+1)
			}
		}
	}
	if catalog, err := Scan(filepath.Join(repoRoot(t), "skills")); err != nil {
		t.Fatalf("Scan: %v", err)
	} else if catalog["cloud-recipes-k8s"] == nil {
		t.Fatal("cloud-recipes-k8s missing from the seeded catalog")
	}
}

// TestK8sRecipesMissingToolSkip executes every executable step with an empty
// PATH and proves it reports the missing dependency instead of failing.
func TestK8sRecipesMissingToolSkip(t *testing.T) {
	set := loadK8sPack(t)
	empty := t.TempDir()
	env := []string{"PATH=" + empty, "HOME=" + t.TempDir()}
	for _, r := range set.Recipes() {
		for i, step := range r.Steps {
			if step.NeedsLLM == nil || *step.NeedsLLM {
				continue
			}
			out, err := k8sRunStep(t, k8sStepCommand(t, step), env)
			if err != nil {
				t.Fatalf("%s step %d must skip cleanly: %v\n%s", r.ID, i+1, err, out)
			}
			if !strings.Contains(out, "skip="+r.ID) {
				t.Fatalf("%s step %d output %q does not report the missing tool", r.ID, i+1, out)
			}
		}
	}
}

// TestK8sRecipesSecretValuesNotPrinted runs the secret and service-account reads
// against a fake kubectl carrying a sentinel value and proves the value never
// reaches stdout.
func TestK8sRecipesSecretValuesNotPrinted(t *testing.T) {
	set := loadK8sPack(t)
	sentinel := "FORGE-SENSITIVE-VALUE"
	encoded := base64.StdEncoding.EncodeToString([]byte(sentinel))
	dir := t.TempDir()
	kubectl := filepath.Join(dir, "kubectl")
	body := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"  *\"get serviceaccount\"*) echo forge-token-secret ;;\n" +
		"  *\"secret forge-token-secret\"*) printf '%s' '" + encoded + "' ;;\n" +
		"  *\"get secret\"*) printf '%s' '{\"data\":{\"token\":\"" + encoded + "\"}}' ;;\n" +
		"  *) echo forge-secret ;;\n" +
		"esac\n"
	if err := os.WriteFile(kubectl, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "HOME=" + t.TempDir()}

	secret := mustRecipe(t, set, "k8s-secret-read")
	out, err := k8sRunStep(t, k8sStepCommand(t, secret.Steps[1]), env)
	if err != nil {
		t.Fatalf("secret read: %v\n%s", err, out)
	}
	if strings.Contains(out, sentinel) || strings.Contains(out, encoded) {
		t.Fatalf("secret read printed the value: %q", out)
	}
	for _, want := range []string{"secret_key=token", "secret_values_printed=no", "sha256="} {
		if !strings.Contains(out, want) {
			t.Fatalf("secret read output %q missing %q", out, want)
		}
	}

	sa := mustRecipe(t, set, "k8s-sa-token-theft")
	out, err = k8sRunStep(t, k8sStepCommand(t, sa.Steps[1]), env)
	if err != nil {
		t.Fatalf("sa token: %v\n%s", err, out)
	}
	if strings.Contains(out, sentinel) || strings.Contains(out, encoded) {
		t.Fatalf("sa token read printed the value: %q", out)
	}
	for _, want := range []string{"sa_token_present=yes", "hint=", "len="} {
		if !strings.Contains(out, want) {
			t.Fatalf("sa token output %q missing %q", out, want)
		}
	}
}

// TestK8sRecipesStateChangingPlanOnly executes every escape/persistence step
// with a fake kubectl and proves no mutating invocation happens: the recipes
// only read, print a plan, record state_change=not-executed and hand off.
func TestK8sRecipesStateChangingPlanOnly(t *testing.T) {
	set := loadK8sPack(t)
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	kubectl := filepath.Join(dir, "kubectl")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> '" + calls + "'\n" +
		"case \"$*\" in\n" +
		"  *\"get pod\"*) printf '%s' '{\"spec\":{\"hostPID\":true,\"hostNetwork\":true,\"containers\":[{\"name\":\"app\",\"securityContext\":{\"privileged\":true,\"capabilities\":{\"add\":[\"SYS_ADMIN\"]}}}],\"volumes\":[{\"hostPath\":{\"path\":\"/var/run/docker.sock\"}}]}}' ;;\n" +
		"  *\"auth can-i\"*) echo yes ;;\n" +
		"  *) echo '' ;;\n" +
		"esac\n"
	if err := os.WriteFile(kubectl, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "HOME=" + t.TempDir()}

	for _, id := range k8sStateChangingIDs {
		r := mustRecipe(t, set, id)
		var joined strings.Builder
		for _, step := range r.Steps {
			if step.NeedsLLM != nil && *step.NeedsLLM {
				continue
			}
			out, err := k8sRunStep(t, k8sStepCommand(t, step), env)
			if err != nil {
				t.Fatalf("%s: %v\n%s", id, err, out)
			}
			joined.WriteString(out)
		}
		if !strings.Contains(joined.String(), "state_change=not-executed") {
			t.Fatalf("%s never records the plan-only state", id)
		}
	}
	raw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		for _, verb := range []string{" apply ", " delete ", " patch ", " replace ", " run "} {
			if strings.Contains(line, verb) {
				t.Fatalf("state-changing recipe invoked %q: %s", strings.TrimSpace(verb), line)
			}
		}
		if strings.Contains(line, " create ") && !strings.Contains(line, " can-i ") {
			t.Fatalf("state-changing recipe invoked create: %s", line)
		}
	}
}

// TestK8sRecipesCapabilityMetadata pins the scheduling metadata: silent harvest,
// loud irreversible persistence, and the plan-only escape group.
func TestK8sRecipesCapabilityMetadata(t *testing.T) {
	set := loadK8sPack(t)
	secret := mustRecipe(t, set, "k8s-secret-read")
	if secret.Noise != 2 || secret.Entry != "low-priv-creds" || !hasValue(secret.Produces, "data") {
		t.Fatalf("secret-read meta = %+v", secret.Meta)
	}
	metadata := mustRecipe(t, set, "k8s-metadata-cloud-creds")
	if metadata.Noise != 1 || !hasValue(metadata.Produces, "creds") {
		t.Fatalf("metadata meta = %+v", metadata.Meta)
	}
	escape := mustRecipe(t, set, "k8s-escape-privileged")
	if escape.Noise != 1 || !hasValue(escape.Produces, "foothold") || !escape.Reversible {
		t.Fatalf("escape meta = %+v", escape.Meta)
	}
	webhook := mustRecipe(t, set, "k8s-admission-webhook-persistence")
	if webhook.Noise != 5 || webhook.Reversible || !hasValue(webhook.Produces, "persistence") {
		t.Fatalf("webhook meta = %+v", webhook.Meta)
	}
	if !hasValue(webhook.Preconditions, "cluster-admin-or-webhook-write") {
		t.Fatalf("webhook preconditions = %v", webhook.Preconditions)
	}
}

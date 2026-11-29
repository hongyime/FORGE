package recipes

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestGCPRecipesLoad proves every promised GCP recipe is present and passes the
// recipe schema (ids, placeholders, transports, timeouts, capability metadata).
func TestGCPRecipesLoad(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-gcp")
	if err != nil {
		t.Fatalf("load gcp pack: %v", err)
	}
	want := []string{
		"gcp-log-evasion",
		"gcp-metadata-credential-harvest",
		"gcp-permission-enumeration",
		"gcp-persistence-functions",
		"gcp-storage-data-access",
		"gcp-token-minting",
		"gcp-workload-identity-backdoor",
	}
	for _, id := range want {
		mustRecipe(t, set, id)
	}
	if set.Len() != len(want) {
		t.Fatalf("recipes = %d, want %d", set.Len(), len(want))
	}
}

// TestGCPRecipesLogEvasionGateOnRuns executes the first log-evasion step
// with allow_log_tampering=true (the default) and proves it runs.
// Remove the gate branch and this test fails.
func TestGCPRecipesLogEvasionGateOnRuns(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-gcp")
	if err != nil {
		t.Fatalf("load gcp pack: %v", err)
	}
	r := mustRecipe(t, set, "gcp-log-evasion")
	if len(r.Steps) == 0 {
		t.Fatal("gcp-log-evasion has no steps")
	}
	command, ok := r.Steps[0].Params["command"].(string)
	if !ok || command == "" {
		t.Fatalf("first step has no command: %+v", r.Steps[0].Params)
	}
	text, invocations := runGCPCommand(t, bash, command, map[string]string{
		"{allow_log_tampering}": "true",
		"{gcp_project}":         "demo-project",
		"{gcp_log_sink}":        "demo-sink",
	})
	if !strings.Contains(text, "log_tampering=enabled") {
		t.Fatalf("gate-on output %q does not report enabled", text)
	}
	for _, want := range []string{"logging sinks list --project=demo-project", "projects get-iam-policy demo-project"} {
		if !strings.Contains(invocations, want) {
			t.Fatalf("gcloud invocations %q do not contain %q", invocations, want)
		}
	}
}

// TestGCPRecipesLogEvasionGateOffBlocks executes the first log-evasion step
// with allow_log_tampering=false and proves it is blocked.
func TestGCPRecipesLogEvasionGateOffBlocks(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-gcp")
	if err != nil {
		t.Fatalf("load gcp pack: %v", err)
	}
	r := mustRecipe(t, set, "gcp-log-evasion")
	if len(r.Steps) == 0 {
		t.Fatal("gcp-log-evasion has no steps")
	}
	command, ok := r.Steps[0].Params["command"].(string)
	if !ok || command == "" {
		t.Fatalf("first step has no command: %+v", r.Steps[0].Params)
	}
	text, invocations := runGCPCommand(t, bash, command, map[string]string{
		"{allow_log_tampering}": "false",
		"{gcp_project}":         "demo-project",
		"{gcp_log_sink}":        "demo-sink",
	})
	if !strings.Contains(text, "log_tampering=gated") {
		t.Fatalf("gate-off output %q does not report the gate", text)
	}
	if strings.Contains(text, "log_sink=") || strings.Contains(text, "log_tampering=enabled") {
		t.Fatalf("gate-off output executed the tamper branch: %q", text)
	}
	if invocations != "" {
		t.Fatalf("gate-off branch invoked gcloud: %q", invocations)
	}
}

func runGCPCommand(t *testing.T, bash, command string, vars map[string]string) (string, string) {
	t.Helper()
	fakeDir := t.TempDir()
	invocations := filepath.Join(t.TempDir(), "gcloud-invocations")
	fakeGCloud := filepath.Join(fakeDir, "gcloud")
	if err := os.WriteFile(fakeGCloud, []byte("#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$FORGE_TEST_GCLOUD_LOG\"\n"), 0o700); err != nil {
		t.Fatalf("write fake gcloud: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, "-c", strings.NewReplacer(flattenVars(vars)...).Replace(command))
	cmd.Env = append(os.Environ(), "PATH="+fakeDir+":"+os.Getenv("PATH"), "FORGE_TEST_GCLOUD_LOG="+invocations)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gcp recipe step failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(invocations)
	if os.IsNotExist(err) {
		return string(out), ""
	}
	if err != nil {
		t.Fatalf("read fake gcloud invocations: %v", err)
	}
	return string(out), string(raw)
}

// TestGCPRecipesCapabilityMetadata locks the scheduling metadata the pack
// promises: silent harvesting, read-only enumeration, loud irreversible
// persistence, and the gated log-evasion preconditions.
func TestGCPRecipesCapabilityMetadata(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-gcp")
	if err != nil {
		t.Fatalf("load gcp pack: %v", err)
	}
	harvest := mustRecipe(t, set, "gcp-metadata-credential-harvest")
	if harvest.Noise != 0 {
		t.Fatalf("harvest noise = %d, want 0", harvest.Noise)
	}
	enum := mustRecipe(t, set, "gcp-permission-enumeration")
	if enum.Noise != 1 || enum.Entry != "none" || !enum.Reversible {
		t.Fatalf("enumeration meta = %+v, want noise 1 / entry none / reversible", enum.Meta)
	}
	backdoor := mustRecipe(t, set, "gcp-persistence-functions")
	if backdoor.Noise != 4 || backdoor.Reversible || !hasValue(backdoor.Produces, "persistence") {
		t.Fatalf("persistence meta = %+v, want noise 4 / irreversible / persistence", backdoor.Meta)
	}
	evasion := mustRecipe(t, set, "gcp-log-evasion")
	if evasion.Noise != 5 || evasion.Reversible || !hasValue(evasion.Preconditions, "allow-log-tampering-enabled") {
		t.Fatalf("log-evasion meta = %+v, want noise 5 / irreversible / gate precondition", evasion.Meta)
	}
}

func hasValue(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

package recipes

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestAzureRecipesLoad proves every promised Azure recipe is present and passes
// the recipe schema (ids, placeholders, transports, timeouts, capability
// metadata).
func TestAzureRecipesLoad(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-azure")
	if err != nil {
		t.Fatalf("load azure pack: %v", err)
	}
	want := []string{
		"azure-app-registration-credentials",
		"azure-diagnostic-tamper",
		"azure-directory-role-escalation",
		"azure-keyvault-data-plane",
		"azure-kudu-exec",
		"azure-mi-token-harvest",
		"azure-persistence-backdoors",
		"azure-storage-data-access",
	}
	for _, id := range want {
		mustRecipe(t, set, id)
	}
	if set.Len() != len(want) {
		t.Fatalf("recipes = %d, want %d", set.Len(), len(want))
	}
}

// TestAzureRecipesTamperGateOffIsNoOp executes every tamper step with
// allow_log_tampering=false and proves each exits successfully without reaching
// a provider command. Remove the gate branch and this test fails.
func TestAzureRecipesTamperGateOffIsNoOp(t *testing.T) {
	set := loadAzureSet(t)
	r := mustRecipe(t, set, "azure-diagnostic-tamper")
	runGatedSteps(t, r, map[string]string{
		"{allow_log_tampering}":      "false",
		"{azure_resource_id}":        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct",
		"{azure_diagnostic_setting}": "diag-1",
		"{azure_alert}":              "alert-1",
		"{azure_rg}":                 "rg",
	}, "log_tampering=gated", "az monitor")
}

// TestAzureRecipesDestructiveDataGateOnRuns proves the public-blob and
// Key Vault access-policy writes run when allow_destructive_data_ops=true (the default).
func TestAzureRecipesDestructiveDataGateOnRuns(t *testing.T) {
	set := loadAzureSet(t)
	storage := mustRecipe(t, set, "azure-storage-data-access")
	if len(storage.Steps) != 3 {
		t.Fatalf("storage steps = %d, want 3", len(storage.Steps))
	}
	invocations := runCommand(t, storage.Steps[2].Params["command"].(string), map[string]string{
		"{allow_destructive_data_ops}": "true",
		"{azure_storage_account}":      "acct",
		"{azure_container}":            "data",
	}, "blob_public_access=")
	assertProviderInvocation(t, invocations, "storage container set-permission")

	vault := mustRecipe(t, set, "azure-keyvault-data-plane")
	if len(vault.Steps) != 3 {
		t.Fatalf("keyvault steps = %d, want 3", len(vault.Steps))
	}
	invocations = runCommand(t, vault.Steps[2].Params["command"].(string), map[string]string{
		"{allow_destructive_data_ops}": "true",
		"{azure_keyvault}":             "kv-1",
		"{azure_principal_id}":         "principal-1",
	}, "keyvault_access_policy=")
	assertProviderInvocation(t, invocations, "keyvault set-policy")
}

// TestAzureRecipesDestructiveDataGateOffBlocks proves the public-blob and
// Key Vault access-policy writes are blocked when allow_destructive_data_ops=false.
func TestAzureRecipesDestructiveDataGateOffBlocks(t *testing.T) {
	set := loadAzureSet(t)
	storage := mustRecipe(t, set, "azure-storage-data-access")
	if len(storage.Steps) != 3 {
		t.Fatalf("storage steps = %d, want 3", len(storage.Steps))
	}
	invocations := runCommand(t, storage.Steps[2].Params["command"].(string), map[string]string{
		"{allow_destructive_data_ops}": "false",
		"{azure_storage_account}":      "acct",
		"{azure_container}":            "data",
	}, "data_ops=gated")
	assertProviderNotInvoked(t, invocations, "storage container")

	vault := mustRecipe(t, set, "azure-keyvault-data-plane")
	if len(vault.Steps) != 3 {
		t.Fatalf("keyvault steps = %d, want 3", len(vault.Steps))
	}
	invocations = runCommand(t, vault.Steps[2].Params["command"].(string), map[string]string{
		"{allow_destructive_data_ops}": "false",
		"{azure_keyvault}":             "kv-1",
		"{azure_principal_id}":         "principal-1",
	}, "data_ops=gated")
	assertProviderNotInvoked(t, invocations, "keyvault set-policy")
}

// TestAzureRecipesCapabilityMetadata locks the scheduling metadata the pack
// promises: silent harvesting, read-only data access, loud irreversible
// persistence/escalation, and the gated tamper preconditions.
func TestAzureRecipesCapabilityMetadata(t *testing.T) {
	set := loadAzureSet(t)
	harvest := mustRecipe(t, set, "azure-mi-token-harvest")
	if harvest.Noise != 0 || !harvest.Reversible || !hasValue(harvest.Produces, "creds") {
		t.Fatalf("harvest meta = %+v, want noise 0 / reversible / creds", harvest.Meta)
	}
	storage := mustRecipe(t, set, "azure-storage-data-access")
	if storage.Entry != "low-priv-creds" || !hasValue(storage.Produces, "data") || !storage.Reversible {
		t.Fatalf("storage meta = %+v, want low-priv-creds / data / reversible", storage.Meta)
	}
	persist := mustRecipe(t, set, "azure-persistence-backdoors")
	if persist.Noise != 4 || persist.Reversible || !hasValue(persist.Produces, "persistence") {
		t.Fatalf("persistence meta = %+v, want noise 4 / irreversible / persistence", persist.Meta)
	}
	escalation := mustRecipe(t, set, "azure-directory-role-escalation")
	if escalation.Noise != 5 || escalation.Reversible || !hasValue(escalation.Produces, "creds") {
		t.Fatalf("escalation meta = %+v, want noise 5 / irreversible / creds", escalation.Meta)
	}
	tamper := mustRecipe(t, set, "azure-diagnostic-tamper")
	if tamper.Noise != 5 || tamper.Reversible || !hasValue(tamper.Preconditions, "allow-log-tampering-enabled") {
		t.Fatalf("tamper meta = %+v, want noise 5 / irreversible / gate precondition", tamper.Meta)
	}
}

// TestAzureRecipesDoNotPrintCredentials proves no recipe echoes a bearer token,
// IDENTITY_HEADER, SAS, secret value or storage key.
func TestAzureRecipesDoNotPrintCredentials(t *testing.T) {
	set := loadAzureSet(t)
	forbidden := regexp.MustCompile(`(?mi)^\s*echo\s+.*\$(IDENTITY_HEADER|sas|value|token|body|secret)\b`)
	for _, r := range set.Recipes() {
		for i, step := range r.Steps {
			command, _ := step.Params["command"].(string)
			if forbidden.MatchString(command) {
				t.Errorf("%s step %d echoes a credential-bearing variable", r.ID, i+1)
			}
		}
	}
}

func loadAzureSet(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "cloud-recipes-azure")
	if err != nil {
		t.Fatalf("load azure pack: %v", err)
	}
	return set
}

// runGatedSteps executes each step of a gated recipe and asserts it reports the
// gate and does not run the provider command.
func runGatedSteps(t *testing.T, r Recipe, vars map[string]string, wantGated, forbidden string) {
	t.Helper()
	if len(r.Steps) == 0 {
		t.Fatalf("%s has no steps", r.ID)
	}
	for i, step := range r.Steps {
		command, ok := step.Params["command"].(string)
		if !ok || command == "" {
			t.Fatalf("%s step %d has no command", r.ID, i+1)
		}
		invocations := runCommand(t, command, vars, wantGated)
		assertProviderNotInvoked(t, invocations, forbidden)
	}
}

func runCommand(t *testing.T, command string, vars map[string]string, wantOutput string) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	fakeDir := t.TempDir()
	invocations := filepath.Join(t.TempDir(), "az-invocations")
	fakeAz := filepath.Join(fakeDir, "az")
	if err := os.WriteFile(fakeAz, []byte("#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$FORGE_TEST_AZ_LOG\"\n"), 0o700); err != nil {
		t.Fatalf("write fake az: %v", err)
	}
	replacer := strings.NewReplacer(flattenVars(vars)...)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, "-c", replacer.Replace(command))
	cmd.Env = append(os.Environ(), "PATH="+fakeDir+":"+os.Getenv("PATH"), "FORGE_TEST_AZ_LOG="+invocations)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gated step failed: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, wantOutput) {
		t.Fatalf("output %q does not report %q", text, wantOutput)
	}
	raw, err := os.ReadFile(invocations)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatalf("read fake az invocations: %v", err)
	}
	return string(raw)
}

func assertProviderInvocation(t *testing.T, invocations, want string) {
	t.Helper()
	if !strings.Contains(invocations, want) {
		t.Fatalf("provider invocation %q does not contain %q", invocations, want)
	}
}

func assertProviderNotInvoked(t *testing.T, invocations, forbidden string) {
	t.Helper()
	if strings.Contains(invocations, forbidden) {
		t.Fatalf("gate-off branch executed provider command %q", invocations)
	}
}

func flattenVars(vars map[string]string) []string {
	out := make([]string, 0, len(vars)*2)
	for k, v := range vars {
		out = append(out, k, v)
	}
	return out
}

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

// fakeJWT builds an unsigned three-part token with the given claims.
func fakeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(body) + ".signature"
}

// TestAzureCapabilitiesCloudFoxFakeBinarySmoke runs a real fake cloudfox,
// checks its argv/env, and verifies the Azure permission map becomes facts
// without leaking the client secret.
func TestAzureCapabilitiesCloudFoxFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	secretFile := filepath.Join(dir, "secret.txt")
	script := filepath.Join(dir, "cloudfox")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"printf '%s' \"$AZURE_CLIENT_SECRET\" > '" + secretFile + "'\n" +
		"cat <<'JSON'\n" +
		`[{"principal":"ops@contoso.onmicrosoft.com","permissions":["Microsoft.Compute/virtualMachines/read","Microsoft.Authorization/roleAssignments/write","Directory.Read.All","-Microsoft.Storage/storageAccounts/delete"],"permissions_cat":{"high":["Microsoft.Compute/virtualMachines/read"],"critical":["Microsoft.Authorization/roleAssignments/write"]},"resources":["/subscriptions/sub-1"]}]` + "\n" +
		"JSON\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "CLIENT-SECRET-VALUE"
	cfg := azureCapabilityConfig{
		Tenant:       "contoso.onmicrosoft.com",
		Subscription: "sub-1",
		Engine:       "cloudfox",
		Creds:        azureCreds{TenantID: "contoso.onmicrosoft.com", ClientID: "client-1", ClientSecret: secret, SubscriptionID: "sub-1"},
		CloudFoxPath: script,
	}
	res, err := runAzureCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	gotArgv := strings.Fields(readFileString(t, argvFile))
	wantArgv := []string{"azure", "--tenant", "contoso.onmicrosoft.com", "--subscription", "sub-1", "all-checks"}
	if strings.Join(gotArgv, " ") != strings.Join(wantArgv, " ") {
		t.Fatalf("cloudfox argv = %v, want %v", gotArgv, wantArgv)
	}
	if got := readFileString(t, secretFile); got != secret {
		t.Fatalf("child env secret = %q, want the configured secret", got)
	}
	byKey := map[string]azureCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+"/"+f.Action] = f
	}
	get, ok := byKey["microsoft.compute/virtualMachines/read"]
	if !ok {
		t.Fatalf("ARM permission not parsed; facts = %+v", res.Facts)
	}
	if get.Risk != "high" || get.Principal != "ops@contoso.onmicrosoft.com" || get.Resource != "/subscriptions/sub-1" {
		t.Fatalf("ARM fact = %+v", get)
	}
	if byKey["microsoft.authorization/roleAssignments/write"].Risk != "critical" {
		t.Fatalf("roleAssignments/write risk = %q, want critical", byKey["microsoft.authorization/roleAssignments/write"].Risk)
	}
	if byKey["graph/Directory.Read.All"].Action != "Directory.Read.All" {
		t.Fatalf("Graph scope not parsed: %+v", res.Facts)
	}
	if _, denied := byKey["microsoft.storage/storageAccounts/delete"]; denied {
		t.Fatal("denied permission was recorded as a grant")
	}
	payload, err := json.Marshal(buildAzureCapabilityPayload(res, []int64{1}, nil, secret))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), secret) {
		t.Fatalf("tool payload leaked the client secret: %s", payload)
	}
}

// TestAzureCapabilitiesAzurePEASFakeBinarySmoke runs a fake python that writes
// the AzurePEAS JSON output to the argv-supplied path. The bearer tokens must
// travel through the environment, never argv.
func TestAzureCapabilitiesAzurePEASFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	fakePython := filepath.Join(dir, "python3")
	argvFile := filepath.Join(dir, "argv.txt")
	armFile := filepath.Join(dir, "arm.txt")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"printf '%s' \"$FORGE_AZURE_ARM_TOKEN\" > '" + armFile + "'\n" +
		"out=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--out-json-path\" ]; then out=\"$2\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"cat > \"$out\" <<'JSON'\n" +
		`[{"principal":{"userPrincipalName":"svc@contoso.onmicrosoft.com"},"permissions":["Microsoft.KeyVault/vaults/secrets/getSecret","User.Read.All"],"permissions_cat":{"critical":["Microsoft.KeyVault/vaults/secrets/getSecret"],"medium":["User.Read.All"]},"resources":["/subscriptions/sub-1"]}]` + "\n" +
		"JSON\n"
	if err := os.WriteFile(fakePython, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	arm := fakeJWT(t, map[string]any{"tid": "tenant-1", "exp": 4102444800})
	cfg := azureCapabilityConfig{
		Engine:        "azurepeass",
		AzurePEASPath: "/vendor/AzurePEAS.py",
		PythonPath:    fakePython,
		ARMToken:      arm,
	}
	res, err := runAzureCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	argv := readFileString(t, argvFile)
	for _, want := range []string{"-c", "/vendor/AzurePEAS.py", "--no-update-rules", "--no-ask", "--out-json-path"} {
		if !strings.Contains(argv, want) {
			t.Fatalf("argv missing %q: %s", want, argv)
		}
	}
	if strings.Contains(argv, arm) {
		t.Fatalf("token leaked into argv: %s", argv)
	}
	if got := readFileString(t, armFile); got != arm {
		t.Fatalf("child env token = %q, want the configured token", got)
	}
	byKey := map[string]azureCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+"/"+f.Action] = f
	}
	if byKey["microsoft.keyvault/vaults/secrets/getSecret"].Risk != "critical" {
		t.Fatalf("Key Vault fact = %+v", byKey["microsoft.keyvault/vaults/secrets/getSecret"])
	}
	if byKey["graph/User.Read.All"].Risk != "medium" {
		t.Fatalf("Graph fact = %+v", byKey["graph/User.Read.All"])
	}
}

// TestAzureCapabilitiesRoadReconFakeBinarySmoke drives the two-step ROADtools
// flow with a fake binary: gather reads the token on stdin, dump exports
// Entra objects that become identity facts.
func TestAzureCapabilitiesRoadReconFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "roadrecon")
	stdinFile := filepath.Join(dir, "stdin.json")
	argvFile := filepath.Join(dir, "argv.txt")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> '" + argvFile + "'\n" +
		"case \"$1\" in\n" +
		"  gather) cat > '" + stdinFile + "' ; echo gathered ;;\n" +
		"  dump) out=\"\"\n" +
		"    while [ \"$#\" -gt 0 ]; do if [ \"$1\" = \"--output\" ]; then out=\"$2\"; fi; shift; done\n" +
		"    cat > \"$out\" <<'JSON'\n" +
		`[{"type":"User","displayName":"Alice Admin","userPrincipalName":"alice@contoso.com","objectId":"obj-1"},{"type":"DirectoryRole","displayName":"Global Administrator","roleTemplateId":"role-1","objectId":"role-obj"}]` + "\n" +
		"JSON\n" +
		"    ;;\n" +
		"esac\n"
	if err := os.WriteFile(fake, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	token := fakeJWT(t, map[string]any{"tid": "tenant-1", "exp": 4102444800})
	cfg := azureCapabilityConfig{Engine: "roadrecon", GraphToken: token, RoadReconPath: fake}
	res, err := runAzureCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	argv := readFileString(t, argvFile)
	if !strings.Contains(argv, "gather --tokens-stdin") {
		t.Fatalf("gather argv missing --tokens-stdin: %s", argv)
	}
	if strings.Contains(argv, token) {
		t.Fatalf("token leaked into argv: %s", argv)
	}
	stdin := readFileString(t, stdinFile)
	var tokenDoc map[string]any
	if err := json.Unmarshal([]byte(stdin), &tokenDoc); err != nil {
		t.Fatalf("stdin token JSON invalid: %v (%s)", err, stdin)
	}
	if tokenDoc["accessToken"] != token || tokenDoc["tenantId"] != "tenant-1" || tokenDoc["tokenType"] != "Bearer" {
		t.Fatalf("stdin token doc = %v", tokenDoc)
	}
	byKey := map[string]azureCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+"/"+f.Action] = f
	}
	user, ok := byKey["entra-id/user"]
	if !ok {
		t.Fatalf("user identity fact missing; facts = %+v", res.Facts)
	}
	if user.Principal != "alice@contoso.com" || user.Resource != "Alice Admin" {
		t.Fatalf("user identity fact = %+v", user)
	}
	role, ok := byKey["entra-id/directoryRole"]
	if !ok || role.Resource != "Global Administrator" {
		t.Fatalf("directory role identity fact = %+v (facts %+v)", role, res.Facts)
	}
	t.Logf("parsed Azure identity fact: service=%s action=%s resource=%s principal=%s", user.Service, user.Action, user.Resource, user.Principal)
}

// TestAzureCapabilitiesMalformedJSONDegrades proves malformed or partial JSON
// yields no facts and does not panic.
func TestAzureCapabilitiesMalformedJSONDegrades(t *testing.T) {
	for _, doc := range []string{`{"permissions":[`, `[{"permissions":["Microsoft.Compute/instan`, `{`} {
		if got := parseAzureCapabilityFacts(doc, nil, "cloudfox-azure"); len(got) != 0 {
			t.Fatalf("malformed %q produced %d facts", doc, len(got))
		}
	}
	if got := parseAzureCapabilityFacts("", nil, "cloudfox-azure"); len(got) != 0 {
		t.Fatalf("empty output produced %d facts", len(got))
	}
}

// TestAzureCapabilitiesMasking proves a JWT, SAS signature, storage key and
// client secret can never reach the tool payload or a redacted note.
func TestAzureCapabilitiesMasking(t *testing.T) {
	token := fakeJWT(t, map[string]any{"tid": "tenant-1", "exp": 4102444800})
	sas := "https://acct.blob.core.windows.net/c?sv=2024-01-01&sig=SUPERSECRETSIG"
	key := "AccountKey=U1VQRVJTRUNSRVRTVE9SQUdFS0VZMTIzNDU2Nzg5MA=="
	res := azureCapabilityResult{
		Engine:    "cloudfox",
		Tenant:    "tenant-1",
		Notes:     []string{token + " " + sas + " " + key + ` {"clientSecret":"CLIENT-SECRET"}`},
		rawOutput: token + " " + sas + " " + key,
	}
	payload := buildAzureCapabilityPayload(res, []int64{1}, []int64{2}, "CLIENT-SECRET")
	blob, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, secret := range []string{token, "SUPERSECRETSIG", "U1VQRVJTRUNSRVRTVE9SQUdFS0VZMTIzNDU2Nzg5MA==", "CLIENT-SECRET"} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool payload leaked %q: %s", secret, text)
		}
	}
	redacted := redactAzureCapabilityText(res.Notes[0]+" "+res.rawOutput, "CLIENT-SECRET")
	for _, secret := range []string{token, "SUPERSECRETSIG", "U1VQRVJTRUNSRVRTVE9SQUdFS0VZMTIzNDU2Nzg5MA==", "CLIENT-SECRET"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text leaked %q: %s", secret, redacted)
		}
	}
	if got := azureCapabilityCredentialFacts(res.rawOutput, "host-1", "svc"); len(got) != 3 {
		t.Fatalf("credential facts = %d, want 3 (token, SAS, key)", len(got))
	} else {
		for _, f := range got {
			if strings.Contains(f.Hint, token) || strings.Contains(f.Hint, "SUPERSECRETSIG") {
				t.Fatalf("credential fact leaked a secret: %+v", f)
			}
		}
	}
}

// TestAzureCapabilitiesMissingBinarySkips proves a missing engine degrades to
// a note instead of an error.
func TestAzureCapabilitiesMissingBinarySkips(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	res, err := runAzureCapabilities(context.Background(), azureCapabilityConfig{Engine: "cloudfox"}, nil)
	if err != nil {
		t.Fatalf("missing cloudfox must skip cleanly: %v", err)
	}
	if len(res.Facts) != 0 {
		t.Fatalf("facts = %d, want 0", len(res.Facts))
	}
	if len(res.Notes) == 0 || !strings.Contains(strings.Join(res.Notes, " "), "not found") {
		t.Fatalf("notes = %v, want a not-found note", res.Notes)
	}
}

// TestAzureCapabilitiesInvalidEngine rejects an unknown engine and flag-like
// tenant values before any process starts.
func TestAzureCapabilitiesInvalidEngine(t *testing.T) {
	if _, err := runAzureCapabilities(context.Background(), azureCapabilityConfig{Engine: "bogus"}, nil); err == nil {
		t.Fatal("unknown engine must be rejected")
	}
	if _, err := runAzureCapabilities(context.Background(), azureCapabilityConfig{Engine: "cloudfox", Tenant: "--evil"}, nil); err == nil {
		t.Fatal("flag-like tenant must be rejected")
	}
}

// TestCloudCapRegistryRegistersAWSGCPAndAzure proves the additive registry
// exposes all provider tools once, with no duplicate names.
func TestCloudCapRegistryRegistersAWSGCPAndAzure(t *testing.T) {
	s := &Server{}
	names := map[string]int{}
	for _, tool := range cloudCapabilityTools(s) {
		names[tool.Name()]++
	}
	for _, want := range []string{"aws_capabilities", "gcp_capabilities", "azure_capabilities"} {
		if names[want] != 1 {
			t.Fatalf("tool %q registered %d times, want exactly 1 (all names: %v)", want, names[want], names)
		}
	}
	again := map[string]int{}
	for _, tool := range cloudCapabilityTools(s) {
		again[tool.Name()]++
	}
	if len(again) != len(names) {
		t.Fatalf("registry is not deterministic: %v vs %v", names, again)
	}
	t.Logf("registry tools: %v", names)
}

// TestAzureCapabilitiesWiring proves the production seed path writes the Azure
// tool, worker-bound and idempotently.
func TestAzureCapabilitiesWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()
	key := "azure_capabilities"
	cleanup := func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, key) }
	cleanup()
	t.Cleanup(cleanup)
	s := &Server{m: &Manager{pg: pg}}
	for i := 0; i < 2; i++ {
		if err := s.seedCloudCapabilityTools(); err != nil {
			t.Fatalf("seed attempt %d: %v", i, err)
		}
	}
	var seeded int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, key).Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	if seeded != 1 {
		t.Fatalf("%s rows = %d, want 1 (SeedTool idempotent)", key, seeded)
	}
	row, err := pg.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("%s row missing: %v", key, err)
	}
	if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
		t.Fatalf("%s seeded system=%v enabled=%v agents=%v, want true/true/[worker]", key, row.System, row.Enabled, row.Agents)
	}
}

// TestAzureCapabilitiesFactRecord verifies the fact payload keeps the Azure
// permission fields and uses the shared cloud_capability kind.
func TestAzureCapabilitiesFactRecord(t *testing.T) {
	rec := &captureFactRecorder{}
	facts := []azureCapabilityFact{{
		Principal: "alice@contoso.com",
		Service:   "microsoft.authorization",
		Action:    "roleAssignments/write",
		Resource:  "/subscriptions/sub-1",
		Risk:      "critical",
		Source:    "cloudfox-azure",
	}}
	ids, err := recordAzureCapabilityFacts(rec, facts, []int64{7})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(ids) != 1 || len(rec.payloads) != 1 {
		t.Fatalf("ids=%v payloads=%d", ids, len(rec.payloads))
	}
	p := rec.payloads[0]
	if p["kind"] != azureCapabilityFactKind || p["service"] != "microsoft.authorization" || p["action"] != "roleAssignments/write" || p["risk"] != "critical" {
		t.Fatalf("payload = %v", p)
	}
	if p["principal"] != facts[0].Principal || p["resource"] != facts[0].Resource {
		t.Fatalf("payload lost principal/resource: %v", p)
	}
}

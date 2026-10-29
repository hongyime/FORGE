package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"forge/agent"
	"forge/db"
)

func putCloudCreds(t *testing.T, s *Server, key, value string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{key: value})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest("PUT", "/api/settings", bytes.NewReader(body)))
	return rec
}

func TestCloudEnumAzureEnvWhitelist(t *testing.T) {
	for _, k := range cloudForbiddenEnv {
		t.Setenv(k, "must-not-leak")
	}
	t.Setenv("AZURE_CLIENT_ID", "parent-client-id-should-not-leak")

	env := strings.Join(azureEnumEnv(azureCreds{
		TenantID:       "tenant-1",
		ClientID:       "client-1",
		ClientSecret:   "azure-secret",
		SubscriptionID: "sub-1",
	}), "\n")
	for _, want := range []string{"AZURE_TENANT_ID=tenant-1", "AZURE_CLIENT_ID=client-1", "AZURE_CLIENT_SECRET=azure-secret", "AZURE_SUBSCRIPTION_ID=sub-1"} {
		if !strings.Contains(env, want) {
			t.Fatalf("expected %q in env, got:\n%s", want, env)
		}
	}
	for _, k := range cloudForbiddenEnv {
		if strings.Contains(env, k+"=") {
			t.Fatalf("forbidden env %s leaked:\n%s", k, env)
		}
	}
	if strings.Contains(env, "parent-client-id-should-not-leak") {
		t.Fatalf("parent Azure env leaked:\n%s", env)
	}
}

func TestCloudEnumGCPEnvWhitelist(t *testing.T) {
	for _, k := range cloudForbiddenEnv {
		t.Setenv(k, "must-not-leak")
	}
	t.Setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", "parent-token-should-not-leak")

	env := strings.Join(gcpEnumEnv(gcpCreds{AccessToken: "gcp-token", ProjectID: "proj-1"}), "\n")
	for _, want := range []string{"CLOUDSDK_AUTH_ACCESS_TOKEN=gcp-token", "GOOGLE_CLOUD_PROJECT=proj-1", "CLOUDSDK_CORE_PROJECT=proj-1"} {
		if !strings.Contains(env, want) {
			t.Fatalf("expected %q in env, got:\n%s", want, env)
		}
	}
	for _, k := range cloudForbiddenEnv {
		if strings.Contains(env, k+"=") {
			t.Fatalf("forbidden env %s leaked:\n%s", k, env)
		}
	}
	if strings.Contains(env, "parent-token-should-not-leak") {
		t.Fatalf("parent GCP env leaked:\n%s", env)
	}
}

func TestCloudEnumMultiProbeThreeState(t *testing.T) {
	cases := []struct{ adapter, presentHint, credsHint string }{
		{azureEnumeratorBin, azurePresentHint, azureCredsHint},
		{gcpEnumeratorBin, gcpPresentHint, gcpCredsHint},
	}
	for _, tc := range cases {
		absent := makeEnumProbe(tc.adapter, tc.presentHint, tc.credsHint, false, false)
		if absent.Present || absent.Supported || absent.Ready || absent.Hint != tc.presentHint {
			t.Fatalf("%s absent probe wrong: %+v", tc.adapter, absent)
		}
		present := makeEnumProbe(tc.adapter, tc.presentHint, tc.credsHint, true, false)
		if !present.Present || !present.Supported || present.Ready || present.Hint != tc.credsHint {
			t.Fatalf("%s present-no-creds probe wrong: %+v", tc.adapter, present)
		}
		ready := makeEnumProbe(tc.adapter, tc.presentHint, tc.credsHint, true, true)
		if !ready.Present || !ready.Supported || !ready.Ready || ready.Hint != "" {
			t.Fatalf("%s ready probe wrong: %+v", tc.adapter, ready)
		}
	}
}

func TestCloudEnumCredsSealedAndMasked(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4)`,
			settingAzureCreds, settingGCPCreds, settingAzureEnumExe, settingGCPEnumExe)
	})

	azurePlain := `{"tenant_id":"tenant-abc","client_id":"client-xyz","client_secret":"azure-plaintext-secret","subscription_id":"sub-1"}`
	if rec := putCloudCreds(t, s, settingAzureCreds, azurePlain); rec.Code != 200 {
		t.Fatalf("put azure creds: %d %s", rec.Code, rec.Body.String())
	}
	azureStored, _, _ := pg.GetSetting(settingAzureCreds)
	if !strings.HasPrefix(azureStored, sealedValuePrefix) || strings.Contains(azureStored, "azure-plaintext-secret") {
		t.Fatalf("azure creds not sealed: %q", azureStored)
	}
	azure, ok, err := s.azureCreds()
	if err != nil || !ok || azure.ClientSecret != "azure-plaintext-secret" {
		t.Fatalf("azure creds round-trip: ok=%v err=%v creds=%+v", ok, err, azure)
	}
	if m := azure.masked(); strings.Contains(m, "azure-plaintext-secret") || !strings.Contains(m, "tenant") {
		t.Fatalf("azure masked view leaked or lost hint: %s", m)
	}

	gcpPlain := `{"access_token":"gcp-plaintext-token","project_id":"proj-1"}`
	if rec := putCloudCreds(t, s, settingGCPCreds, gcpPlain); rec.Code != 200 {
		t.Fatalf("put gcp creds: %d %s", rec.Code, rec.Body.String())
	}
	gcpStored, _, _ := pg.GetSetting(settingGCPCreds)
	if !strings.HasPrefix(gcpStored, sealedValuePrefix) || strings.Contains(gcpStored, "gcp-plaintext-token") {
		t.Fatalf("gcp creds not sealed: %q", gcpStored)
	}
	gcp, ok, err := s.gcpCreds()
	if err != nil || !ok || gcp.AccessToken != "gcp-plaintext-token" || gcp.ProjectID != "proj-1" {
		t.Fatalf("gcp creds round-trip: ok=%v err=%v creds=%+v", ok, err, gcp)
	}
	if m := gcp.masked(); strings.Contains(m, "gcp-plaintext-token") {
		t.Fatalf("gcp masked view leaked: %s", m)
	}

	payload, _ := json.Marshal(s.settingsPayload())
	for _, flag := range []string{`"azure_enum_creds_set":true`, `"gcp_enum_creds_set":true`} {
		if !strings.Contains(string(payload), flag) {
			t.Fatalf("settings payload missing %s: %s", flag, payload)
		}
	}
	for _, secret := range []string{"azure-plaintext-secret", "gcp-plaintext-token"} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("settings payload leaked %s", secret)
		}
	}

	if rec := putCloudCreds(t, s, settingAzureCreds, `{"tenant_id":"only-tenant"}`); rec.Code != 400 {
		t.Fatalf("incomplete azure creds = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if rec := putCloudCreds(t, s, settingGCPCreds, `{"project_id":"no-token"}`); rec.Code != 400 {
		t.Fatalf("incomplete gcp creds = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestCloudEnumMigratesPlaintextOnRead(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingGCPCreds) })

	if err := pg.SetSetting(settingGCPCreds, `{"access_token":"legacy-token","project_id":"legacy-proj"}`); err != nil {
		t.Fatal(err)
	}
	creds, ok, err := s.gcpCreds()
	if err != nil || !ok || creds.AccessToken != "legacy-token" {
		t.Fatalf("first read: ok=%v err=%v creds=%+v", ok, err, creds)
	}
	stored, _, _ := pg.GetSetting(settingGCPCreds)
	if !strings.HasPrefix(stored, sealedValuePrefix) || strings.Contains(stored, "legacy-token") {
		t.Fatalf("plaintext row was not migrated: %q", stored)
	}
}

func TestCloudEnumAzureAndGCPRunFakeBinary(t *testing.T) {
	s, pg, _ := newVaultTestServer(t)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4)`,
			settingAzureCreds, settingGCPCreds, settingAzureEnumExe, settingGCPEnumExe)
	})
	// The test binary doubles as the fake enumerator: argv[1]=="enum" dispatches
	// to fakeEnumEntry, which audits the child env for leaked FORGE secrets.
	if rec := putCloudCreds(t, s, settingAzureCreds, `{"tenant_id":"t","client_id":"c","client_secret":"s"}`); rec.Code != 200 {
		t.Fatalf("put azure creds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putCloudCreds(t, s, settingGCPCreds, `{"access_token":"tok","project_id":"p"}`); rec.Code != 200 {
		t.Fatalf("put gcp creds: %d %s", rec.Code, rec.Body.String())
	}
	if err := pg.SetSetting(settingAzureEnumExe, os.Args[0]); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(settingGCPEnumExe, os.Args[0]); err != nil {
		t.Fatal(err)
	}

	t.Setenv("FORGE_TEST_SECRET", "must-not-leak")
	ctx := context.Background()
	azureOut, err := s.runAzureEnum(ctx, "compute,storage", "fast")
	if err != nil {
		t.Fatalf("runAzureEnum: %v", err)
	}
	if !strings.Contains(azureOut, `"enumerated":"compute,storage"`) || !strings.Contains(azureOut, `-services compute,storage -speed fast`) {
		t.Fatalf("azure output unexpected: %s", azureOut)
	}
	gcpOut, err := s.runGCPEnum(ctx, "compute,iam", "slow")
	if err != nil {
		t.Fatalf("runGCPEnum: %v", err)
	}
	if !strings.Contains(gcpOut, `"enumerated":"compute,iam"`) || !strings.Contains(gcpOut, `-services compute,iam -speed slow`) {
		t.Fatalf("gcp output unexpected: %s", gcpOut)
	}
}

func TestCloudEnumTimeoutKillsProcessTree(t *testing.T) {
	for _, label := range []string{azureEnumeratorBin, gcpEnumeratorBin} {
		start := time.Now()
		_, err := runEnumBinary(context.Background(), label, os.Args[0], []string{"enum", "-services", "hang"}, enumBaseEnv(), 2*time.Second)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("%s: want timeout error, got %v", label, err)
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%s: teardown took too long (%s); process tree not killed", label, time.Since(start))
		}
	}
}

func TestCloudEnumToolsWorkerBound(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg}}

	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key IN ('azure_enum','gcp_enum')`)
		_ = pg.DeleteAgent("t_cloud_unbound")
		agent.ToolAugment = nil
		agent.ToolResolve = nil
	})
	_, _ = pg.Exec(`DELETE FROM tools WHERE key IN ('azure_enum','gcp_enum')`)
	_ = pg.DeleteAgent("t_cloud_unbound")

	if err := s.seedCloudEnum(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := s.seedCloudEnum(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	for _, key := range []string{"aws_enum", "azure_enum", "gcp_enum"} {
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("%s rows = %d, want 1 (SeedTool idempotent)", key, n)
		}
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("%s row missing: %v", key, err)
		}
		if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
			t.Fatalf("%s seeded system=%v enabled=%v agents=%v, want true/true/[worker]", key, row.System, row.Enabled, row.Agents)
		}
	}

	if _, err := pg.CreateAgent("t_cloud_unbound", "Cloud unbound", "not bound to cloud tools"); err != nil {
		t.Fatalf("create unbound agent: %v", err)
	}
	wireAgentAugment(pg, t.TempDir(), s.hostTools)
	wireTools(pg, nil)

	host, _ := s.hostTools()
	for _, key := range []string{"azure_enum", "gcp_enum"} {
		if _, ok := names(host)[key]; !ok {
			t.Fatalf("hostTools does not inject %s", key)
		}
	}
	workerTools, _, cleanupW := agent.AugmentTools(context.Background(), "worker", nil)
	defer cleanupW()
	for _, key := range []string{"azure_enum", "gcp_enum"} {
		if _, ok := names(workerTools)[key]; !ok {
			t.Fatalf("worker lost %s after ToolResolve", key)
		}
	}
	unboundTools, _, cleanupU := agent.AugmentTools(context.Background(), "t_cloud_unbound", nil)
	defer cleanupU()
	for _, key := range []string{"azure_enum", "gcp_enum"} {
		if _, ok := names(unboundTools)[key]; ok {
			t.Fatalf("unbound agent sees %s; ToolResolve must drop it", key)
		}
	}
}

func TestCloudEnumDiscoverySurface(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg}}

	rec := httptest.NewRecorder()
	s.pgCliDiscover(rec, httptest.NewRequest("GET", "/api/system/cli/discover", nil))
	if rec.Code != 200 {
		t.Fatalf("discover status %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Cloud []cloudEnumProbeResult `json:"cloud_enumerators"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode discover response: %v", err)
	}
	got := map[string]bool{}
	for _, row := range body.Cloud {
		got[row.Adapter] = true
	}
	for _, adapter := range []string{"aws-enumerator", azureEnumeratorBin, gcpEnumeratorBin} {
		if !got[adapter] {
			t.Fatalf("discovery surface missing %s: %s", adapter, rec.Body.String())
		}
	}
}

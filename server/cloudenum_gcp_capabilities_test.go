package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

// TestGCPCapabilitiesCloudFoxFakeBinarySmoke runs a real fake cloudfox
// executable, checks its argv and env, and verifies the GCP permission map
// becomes facts without leaking the access token.
func TestGCPCapabilitiesCloudFoxFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	script := filepath.Join(dir, "cloudfox")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"printf '%s' \"$CLOUDSDK_AUTH_ACCESS_TOKEN\" > '" + filepath.Join(dir, "token.txt") + "'\n" +
		"cat <<'JSON'\n" +
		"[{\"principal\":{\"email\":\"tester@example-project.iam.gserviceaccount.com\"}," +
		"\"permissions\":[\"compute.instances.get\",\"iam.serviceAccounts.getAccessToken\",\"-storage.objects.delete\"]," +
		"\"permissions_cat\":{\"high\":[\"compute.instances.get\"],\"critical\":[\"iam.serviceAccounts.getAccessToken\"]}," +
		"\"resources\":[\"projects/example-project\"]}]\n" +
		"JSON\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	token := "ya29.FAKE-TOKEN-VALUE-123456"
	cfg := gcpCapabilityConfig{
		Project:      "example-project",
		Engine:       "cloudfox",
		Creds:        gcpCreds{ProjectID: "example-project", AccessToken: token},
		CloudFoxPath: script,
	}
	res, err := runGCPCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	gotArgv := strings.Fields(readFileString(t, argvFile))
	wantArgv := []string{"gcp", "--project", "example-project", "all-checks"}
	if strings.Join(gotArgv, " ") != strings.Join(wantArgv, " ") {
		t.Fatalf("cloudfox argv = %v, want %v", gotArgv, wantArgv)
	}
	if got := readFileString(t, filepath.Join(dir, "token.txt")); got != token {
		t.Fatalf("child env token = %q, want the configured token", got)
	}
	byKey := map[string]gcpCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+"."+f.Action] = f
	}
	get, ok := byKey["compute.instances.get"]
	if !ok {
		t.Fatalf("compute.instances.get not parsed; facts = %+v", res.Facts)
	}
	if get.Risk != "high" || get.Principal != "tester@example-project.iam.gserviceaccount.com" || get.Resource != "projects/example-project" {
		t.Fatalf("compute.instances.get fact = %+v", get)
	}
	if byKey["iam.serviceAccounts.getAccessToken"].Risk != "critical" {
		t.Fatalf("getAccessToken risk = %q, want critical", byKey["iam.serviceAccounts.getAccessToken"].Risk)
	}
	if _, denied := byKey["storage.objects.delete"]; denied {
		t.Fatal("denied permission was recorded as a grant")
	}
	payload, err := json.Marshal(buildGCPCapabilityPayload(res, []int64{1}, nil, token))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), token) {
		t.Fatalf("tool payload leaked the access token: %s", payload)
	}
	t.Logf("parsed fact: principal=%s service=%s action=%s resource=%s risk=%s", get.Principal, get.Service, get.Action, get.Resource, get.Risk)
}

// TestGCPCapabilitiesGCPPEASFakeBinarySmoke runs a fake python that writes the
// GCPPEAS JSON output to the argv-supplied path.
func TestGCPCapabilitiesGCPPEASFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	fakePython := filepath.Join(dir, "python3")
	body := "#!/bin/sh\n" +
		"out=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--out-json-path\" ]; then out=\"$2\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"cat > \"$out\" <<'JSON'\n" +
		"[{\"principal\":{\"email\":\"svc@example-project.iam.gserviceaccount.com\"}," +
		"\"permissions\":[\"storage.objects.list\",\"resourcemanager.projects.getIamPolicy\"]," +
		"\"permissions_cat\":{\"medium\":[\"storage.objects.list\"],\"high\":[\"resourcemanager.projects.getIamPolicy\"]}," +
		"\"resources\":[\"projects/example-project\"]}]\n" +
		"JSON\n"
	if err := os.WriteFile(fakePython, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := gcpCapabilityConfig{
		Project:     "example-project",
		Engine:      "gcppeass",
		GCPPEASPath: "/vendor/GCPPEAS.py",
		PythonPath:  fakePython,
	}
	res, err := runGCPCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	byKey := map[string]gcpCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+"."+f.Action] = f
	}
	if byKey["storage.objects.list"].Risk != "medium" {
		t.Fatalf("storage.objects.list fact = %+v", byKey["storage.objects.list"])
	}
	if byKey["resourcemanager.projects.getIamPolicy"].Risk != "high" {
		t.Fatalf("getIamPolicy fact = %+v", byKey["resourcemanager.projects.getIamPolicy"])
	}
}

// TestGCPCapabilitiesGCPPEASArgs pins the bounded, non-interactive argv. The
// token and key path must not appear in argv.
func TestGCPCapabilitiesGCPPEASArgs(t *testing.T) {
	argv := buildGCPPEASArgv("/vendor/GCPPEAS.py", "proj-a,proj-b", "/tmp/out.json")
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"--no-update-rules", "--no-ask", "--projects proj-a,proj-b",
		"--threads 5", "--out-json-path /tmp/out.json",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q missing %q", joined, want)
		}
	}
	for _, secret := range []string{"ya29.", "GOOGLE_APPLICATION_CREDENTIALS"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("argv %q leaked %q", joined, secret)
		}
	}
}

// TestGCPCapabilitiesMalformedJSONDegrades proves malformed or partial JSON
// yields no facts and does not panic.
func TestGCPCapabilitiesMalformedJSONDegrades(t *testing.T) {
	for _, doc := range []string{`{"permissions":[`, `[{"permissions":["compute.instan`, `{`} {
		if got := parseGCPCapabilityFacts(doc, nil, "cloudfox-gcp"); len(got) != 0 {
			t.Fatalf("malformed %q produced %d facts", doc, len(got))
		}
	}
	if got := parseGCPCapabilityFacts("", nil, "cloudfox-gcp"); len(got) != 0 {
		t.Fatalf("empty output produced %d facts", len(got))
	}
}

// TestGCPCapabilitiesMasking proves a token, private key, refresh token and
// client secret can never reach the tool payload or a redacted note.
func TestGCPCapabilitiesMasking(t *testing.T) {
	token := "ya29.SECRET-TOKEN-VALUE-123456"
	privateKey := "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----"
	res := gcpCapabilityResult{
		Engine:    "gcppeass",
		Project:   "p",
		Notes:     []string{token + " " + privateKey + ` {"refresh_token":"REFRESH-SECRET","client_secret":"CLIENT-SECRET"}`},
		rawOutput: token,
	}
	payload := buildGCPCapabilityPayload(res, []int64{1}, []int64{2}, token)
	blob, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, secret := range []string{token, "SUPERSECRETKEY", "REFRESH-SECRET", "CLIENT-SECRET"} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool payload leaked %q: %s", secret, text)
		}
	}
	redacted := redactGCPCapabilityText(res.Notes[0]+" "+res.rawOutput, token)
	for _, secret := range []string{token, "SUPERSECRETKEY", "REFRESH-SECRET", "CLIENT-SECRET"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text leaked %q: %s", secret, redacted)
		}
	}
	if got := gcpCapabilityCredentialFacts(res.rawOutput, "host-1", "svc"); len(got) != 1 {
		t.Fatalf("credential facts = %d, want 1", len(got))
	} else if strings.Contains(got[0].Hint, token) {
		t.Fatalf("credential fact leaked the token: %+v", got[0])
	}
}

// TestGCPCapabilitiesMissingBinarySkips proves a missing engine degrades to a
// note instead of an error.
func TestGCPCapabilitiesMissingBinarySkips(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	res, err := runGCPCapabilities(context.Background(), gcpCapabilityConfig{Project: "p", Engine: "cloudfox"}, nil)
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

// TestCloudCapRegistryRegistersAWSAndGCP proves the additive registry exposes
// both provider tools once, with no duplicate names.
func TestCloudCapRegistryRegistersAWSAndGCP(t *testing.T) {
	s := &Server{}
	names := map[string]int{}
	for _, tool := range cloudCapabilityTools(s) {
		names[tool.Name()]++
	}
	for _, want := range []string{"aws_capabilities", "gcp_capabilities"} {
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

// TestGCPCapabilitiesWiring proves the production seed path writes both
// provider tools, worker-bound and idempotently.
func TestGCPCapabilitiesWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()
	keys := []string{"aws_capabilities", "gcp_capabilities"}
	cleanup := func() {
		for _, k := range keys {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, k)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	s := &Server{m: &Manager{pg: pg}}
	for i := 0; i < 2; i++ {
		if err := s.seedCloudCapabilityTools(); err != nil {
			t.Fatalf("seed attempt %d: %v", i, err)
		}
	}
	for _, key := range keys {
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
}

// TestGCPCapabilitiesFactRecord verifies the fact payload keeps the GCP
// permission fields and uses the shared cloud_capability kind.
func TestGCPCapabilitiesFactRecord(t *testing.T) {
	rec := &captureFactRecorder{}
	facts := []gcpCapabilityFact{{
		Principal: "svc@example-project.iam.gserviceaccount.com",
		Service:   "iam",
		Action:    "serviceAccounts.getAccessToken",
		Resource:  "projects/example-project",
		Risk:      "critical",
		Source:    "gcppeass",
	}}
	ids, err := recordGCPCapabilityFacts(rec, facts, []int64{7})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(ids) != 1 || len(rec.payloads) != 1 {
		t.Fatalf("ids=%v payloads=%d", ids, len(rec.payloads))
	}
	p := rec.payloads[0]
	if p["kind"] != gcpCapabilityFactKind || p["service"] != "iam" || p["action"] != "serviceAccounts.getAccessToken" || p["risk"] != "critical" {
		t.Fatalf("payload = %v", p)
	}
	if p["principal"] != facts[0].Principal || p["resource"] != facts[0].Resource {
		t.Fatalf("payload lost principal/resource: %v", p)
	}
}

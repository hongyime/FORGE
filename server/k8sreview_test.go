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

// TestK8sReviewKubeHunterFakeBinarySmoke runs a real fake kube-hunter, checks
// the passive argv, and verifies JSON findings become facts without leaking the
// token that appears in the tool output.
func TestK8sReviewKubeHunterFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	script := filepath.Join(dir, "kube-hunter")
	token := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJmb3JnZS10ZXN0In0.c2VjcmV0LXNpZ25hdHVyZQ"
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"printf 'INFO bootstrap log line\\n'\n" +
		"cat <<'JSON'\n" +
		`{"vulnerabilities":[{"id":"KHV005","location":"10.0.0.1:6443","severity":"high","category":"Information Disclosure","description":"token ` + token + `"}]}` + "\n" +
		"JSON\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := runK8sReview(context.Background(), k8sReviewConfig{
		Target:         "https://10.0.0.1:6443/",
		Engine:         "kube-hunter",
		KubeHunterPath: script,
	}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	gotArgv := strings.Fields(readFileString(t, argvFile))
	wantArgv := []string{"--remote", "10.0.0.1:6443", "--report", "json"}
	if strings.Join(gotArgv, " ") != strings.Join(wantArgv, " ") {
		t.Fatalf("kube-hunter argv = %v, want %v", gotArgv, wantArgv)
	}
	if len(res.Facts) != 1 {
		t.Fatalf("facts = %+v, want 1", res.Facts)
	}
	f := res.Facts[0]
	if f.Source != "kube-hunter" || f.Finding != "KHV005" || f.Risk != "high" || f.Resource != "Information Disclosure" {
		t.Fatalf("fact = %+v", f)
	}
	if f.Subject != "10.0.0.1:6443" || f.Verb != "reported" {
		t.Fatalf("fact subject/verb = %+v", f)
	}
	payload, err := json.Marshal(buildK8sReviewPayload(res, []int64{1}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), token) {
		t.Fatalf("tool payload leaked the JWT: %s", payload)
	}
}

// TestK8sReviewCanIFakeBinarySmoke runs a fake kubectl with a real auth can-i
// table and checks the parsed subject/verb/resource/namespace/risk.
func TestK8sReviewCanIFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	script := filepath.Join(dir, "kubectl")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"cat <<'TABLE'\n" +
		"Resources                                       Non-Resource URLs   Resource Names   Verbs\n" +
		"*.*                                             []                  []               [*]\n" +
		"pods/exec                                       []                  []               [create]\n" +
		"secrets                                         []                  []               [get list]\n" +
		"configmaps                                      []                  [app-config]     [get]\n" +
		"TABLE\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := runK8sReview(context.Background(), k8sReviewConfig{
		Target:      "10.0.0.1:6443",
		Namespace:   "prod",
		Subject:     "system:serviceaccount:prod:app",
		Engine:      "can-i",
		KubectlPath: script,
	}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	joined := strings.Join(strings.Fields(readFileString(t, argvFile)), " ")
	for _, want := range []string{
		"auth can-i --list --namespace prod",
		"--as system:serviceaccount:prod:app",
		"--server=https://10.0.0.1:6443",
		"--insecure-skip-tls-verify",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("kubectl argv %q missing %q", joined, want)
		}
	}
	byKey := map[string]k8sCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Verb+" "+f.Resource] = f
	}
	cases := []struct {
		key, risk string
	}{
		{"* *.*", "critical"},
		{"create pods/exec", "critical"},
		{"get secrets", "high"},
		{"list secrets", "high"},
		{"get configmaps", "low"},
	}
	for _, tc := range cases {
		f, ok := byKey[tc.key]
		if !ok {
			t.Fatalf("fact %q missing; facts = %+v", tc.key, res.Facts)
		}
		if f.Risk != tc.risk || f.Namespace != "prod" || f.Subject != "system:serviceaccount:prod:app" {
			t.Fatalf("fact %q = %+v, want risk %s subject/namespace bound", tc.key, f, tc.risk)
		}
	}
	t.Logf("parsed can-i fact: subject=%s verb=%s resource=%s namespace=%s risk=%s",
		byKey["create pods/exec"].Subject, byKey["create pods/exec"].Verb,
		byKey["create pods/exec"].Resource, byKey["create pods/exec"].Namespace,
		byKey["create pods/exec"].Risk)
}

// TestK8sReviewMalformedOutputDegrades proves truncated JSON and junk can-i
// rows yield no facts and never panic.
func TestK8sReviewMalformedOutputDegrades(t *testing.T) {
	for _, doc := range []string{`{"vulnerabilities":[`, `[{"id":"KHV001"`, `{`} {
		if got := parseKubeHunterFacts(doc, "host"); len(got) != 0 {
			t.Fatalf("malformed %q produced %d facts", doc, len(got))
		}
	}
	if got := parseKubectlCanIFacts("garbage\nno columns here\n", "", "default"); len(got) != 0 {
		t.Fatalf("junk can-i output produced %d facts", len(got))
	}
}

// TestK8sReviewMasking proves a JWT, bearer header, private key and secret JSON
// field can never reach the tool payload.
func TestK8sReviewMasking(t *testing.T) {
	token := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJmb3JnZS10ZXN0In0.c2VjcmV0LXNpZ25hdHVyZQ"
	privateKey := "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----"
	res := k8sReviewResult{
		Engine:    "both",
		Namespace: "default",
		Notes: []string{
			token + " Authorization: Bearer " + token + " " + privateKey + ` {"token":"RAW-SECRET","client-key-data":"KEY-SECRET"}`,
		},
		rawOutput: token,
	}
	payload, err := json.Marshal(buildK8sReviewPayload(res, []int64{1}, []int64{2}))
	if err != nil {
		t.Fatal(err)
	}
	text := string(payload)
	for _, secret := range []string{token, "SUPERSECRETKEY", "RAW-SECRET", "KEY-SECRET"} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool payload leaked %q: %s", secret, text)
		}
	}
	redacted := redactK8sText(res.Notes[0])
	for _, secret := range []string{token, "SUPERSECRETKEY", "RAW-SECRET", "KEY-SECRET"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text leaked %q: %s", secret, redacted)
		}
	}
	facts := k8sCredentialFacts(res.rawOutput, "host-1", "app")
	if len(facts) != 1 {
		t.Fatalf("credential facts = %d, want 1", len(facts))
	}
	if facts[0].Hint == token || strings.Contains(facts[0].Hint, token) || facts[0].Kind != "k8s-token" {
		t.Fatalf("credential fact leaked the token: %+v", facts[0])
	}
	if got := k8sCredentialFacts(res.rawOutput, "", "app"); len(got) != 0 {
		t.Fatalf("credential facts without origin = %d, want 0", len(got))
	}
}

// TestK8sReviewMissingBinarySkips proves missing kube-hunter and kubectl
// degrade to notes instead of an error.
func TestK8sReviewMissingBinarySkips(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	res, err := runK8sReview(context.Background(), k8sReviewConfig{Target: "10.0.0.1", Engine: "both"}, nil)
	if err != nil {
		t.Fatalf("missing binaries must skip cleanly: %v", err)
	}
	if len(res.Facts) != 0 {
		t.Fatalf("facts = %d, want 0", len(res.Facts))
	}
	notes := strings.Join(res.Notes, " ")
	for _, want := range []string{"kube-hunter not found", "kubectl not found"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("notes %q missing %q", notes, want)
		}
	}
}

// TestK8sReviewRejectsUnsafeInput pins the argv trust boundary.
func TestK8sReviewRejectsUnsafeInput(t *testing.T) {
	if _, err := runK8sReview(context.Background(), k8sReviewConfig{Engine: "bogus"}, nil); err == nil {
		t.Fatal("unknown engine accepted")
	}
	if _, err := runK8sReview(context.Background(), k8sReviewConfig{Target: "--remote=evil", Engine: "kube-hunter"}, nil); err == nil {
		t.Fatal("flag-like target accepted")
	}
	if _, err := runK8sReview(context.Background(), k8sReviewConfig{Namespace: "UPPER", Engine: "can-i"}, nil); err == nil {
		t.Fatal("invalid namespace accepted")
	}
	if _, err := runK8sReview(context.Background(), k8sReviewConfig{Subject: "a b", Engine: "can-i"}, nil); err == nil {
		t.Fatal("subject with a space accepted")
	}
}

// TestCloudCapRegistryRegistersK8s proves the additive registry exposes each
// provider tool once, with no duplicate names.
func TestCloudCapRegistryRegistersK8s(t *testing.T) {
	s := &Server{}
	names := map[string]int{}
	for _, tool := range cloudCapabilityTools(s) {
		names[tool.Name()]++
	}
	for _, want := range []string{"aws_capabilities", "gcp_capabilities", "k8s_review"} {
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

// TestK8sReviewFactRecord verifies the fact payload keeps the RBAC fields and
// uses the shared cloud_capability kind.
func TestK8sReviewFactRecord(t *testing.T) {
	rec := &captureFactRecorder{}
	facts := []k8sCapabilityFact{{
		Subject:   "system:serviceaccount:prod:app",
		Verb:      "create",
		Resource:  "pods/exec",
		Namespace: "prod",
		Risk:      "critical",
		Source:    "kubectl-can-i",
	}}
	ids, err := recordK8sCapabilityFacts(rec, facts, []int64{7})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(ids) != 1 || len(rec.payloads) != 1 {
		t.Fatalf("ids=%v payloads=%d", ids, len(rec.payloads))
	}
	p := rec.payloads[0]
	if p["kind"] != k8sReviewFactKind || p["verb"] != "create" || p["resource"] != "pods/exec" || p["risk"] != "critical" {
		t.Fatalf("payload = %v", p)
	}
	if p["subject"] != facts[0].Subject || p["namespace"] != "prod" {
		t.Fatalf("payload lost subject/namespace: %v", p)
	}
}

// TestK8sReviewWiring proves the production seed path writes k8s_review,
// worker-bound and idempotently.
func TestK8sReviewWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()
	cleanup := func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, "k8s_review") }
	cleanup()
	t.Cleanup(cleanup)
	s := &Server{m: &Manager{pg: pg}}
	for i := 0; i < 2; i++ {
		if err := s.seedCloudCapabilityTools(); err != nil {
			t.Fatalf("seed attempt %d: %v", i, err)
		}
	}
	var seeded int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, "k8s_review").Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	if seeded != 1 {
		t.Fatalf("k8s_review rows = %d, want 1 (SeedTool idempotent)", seeded)
	}
	row, err := pg.GetTool("k8s_review")
	if err != nil || row == nil {
		t.Fatalf("k8s_review row missing: %v", err)
	}
	workerBound := false
	for _, a := range row.Agents {
		if a == "worker" {
			workerBound = true
		}
	}
	if !row.System || !row.Enabled || !workerBound {
		t.Fatalf("k8s_review seeded system=%v enabled=%v agents=%v, want true/true/[worker]", row.System, row.Enabled, row.Agents)
	}
}

package server

import (
	"context"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
)

// awsKeyForAccount builds a synthetic modern access key id (AKIA + 16 base32
// characters) whose decoded account id is account. Test-only helper.
func awsKeyForAccount(account string) string {
	var id uint64
	_, _ = fmt.Sscanf(account, "%d", &id)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], id<<7)
	raw := make([]byte, 10)
	copy(raw, buf[2:])
	return "AKIA" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// TestAWSCanaryGuardDecodesAndStops is the pure guard test: a known canary
// account and a documentation placeholder stop, a normal key proceeds, and a
// malformed key errors cleanly.
func TestAWSCanaryGuardDecodesAndStops(t *testing.T) {
	canary := awsKeyForAccount("534261010715")
	if len(canary) != 20 {
		t.Fatalf("fixture key length = %d, want 20", len(canary))
	}
	verdict, err := awsCanaryGuard(canary)
	if err == nil {
		t.Fatal("known canary account proceeded")
	}
	if verdict.AccountID != "534261010715" {
		t.Fatalf("decoded account = %q, want 534261010715", verdict.AccountID)
	}
	if !strings.Contains(err.Error(), "canary guard") {
		t.Fatalf("error %q does not name the canary guard", err)
	}

	normal := awsKeyForAccount("123456789012")
	if _, err := awsCanaryGuard(normal); err != nil {
		t.Fatalf("normal-looking key was rejected: %v", err)
	}
	if _, err := awsCanaryGuard("AKIAIOSFODNN7EXAMPLE"); err == nil {
		t.Fatal("documentation placeholder key proceeded")
	}
	for _, bad := range []string{"", "AKIA", strings.Repeat("A", 20), "ASIA1234567890ABCDEF"} {
		if _, err := awsCanaryGuard(bad); err == nil {
			t.Fatalf("malformed key %q was accepted", bad)
		}
	}
}

// TestAWSCanaryGuardStopsBeforeAnyCall proves the guard runs before the process
// seam: an injected transport fails the test if it is ever called.
func TestAWSCanaryGuardStopsBeforeAnyCall(t *testing.T) {
	called := false
	run := func(context.Context, string, string, []string, []string, time.Duration) (string, error) {
		called = true
		return "", fmt.Errorf("transport must not be called")
	}
	cfg := awsCapabilityConfig{
		Profile:      "canary-profile",
		Engine:       "cloudfox",
		AccessKeyID:  awsKeyForAccount("534261010715"),
		CloudFoxPath: "/bin/true",
	}
	_, err := runAWSCapabilities(context.Background(), cfg, run)
	if err == nil {
		t.Fatal("canary run returned no error")
	}
	if called {
		t.Fatal("canary run reached the transport; guard must stop before any call")
	}
	t.Logf("transport calls=%v; guard error=%v", called, err)
}

// TestCloudFoxFakeBinarySmoke runs a real fake cloudfox executable, checks its
// argv, and verifies the JSON permission map becomes facts.
func TestCloudFoxFakeBinarySmoke(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv.txt")
	script := filepath.Join(dir, "cloudfox")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"cat <<'JSON'\n" +
		"[{\"principal\":{\"arn\":\"arn:aws:iam::123456789012:user/tester\"}," +
		"\"permissions\":[\"s3:GetObject\",\"iam:CreateUser\"]," +
		"\"permissions_cat\":{\"high\":[\"s3:GetObject\"],\"critical\":[\"iam:CreateUser\"]}," +
		"\"resources\":[\"arn:aws:s3:::bucket\"]}]\n" +
		"JSON\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := awsCapabilityConfig{
		Profile:      "test-profile",
		Engine:       "cloudfox",
		AccessKeyID:  awsKeyForAccount("123456789012"),
		Creds:        awsCreds{AccessKeyID: awsKeyForAccount("123456789012"), SecretAccessKey: "secret-value"},
		CloudFoxPath: script,
	}
	res, err := runAWSCapabilities(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	gotArgv := strings.Fields(readFileString(t, argvFile))
	wantArgv := []string{"aws", "--profile", "test-profile", "all-checks"}
	if strings.Join(gotArgv, " ") != strings.Join(wantArgv, " ") {
		t.Fatalf("cloudfox argv = %v, want %v", gotArgv, wantArgv)
	}
	byKey := map[string]awsCapabilityFact{}
	for _, f := range res.Facts {
		byKey[f.Service+":"+f.Action] = f
	}
	get, ok := byKey["s3:GetObject"]
	if !ok {
		t.Fatalf("s3:GetObject not parsed; facts = %+v", res.Facts)
	}
	if get.Risk != "high" || get.Principal != "arn:aws:iam::123456789012:user/tester" || get.Resource != "arn:aws:s3:::bucket" {
		t.Fatalf("s3:GetObject fact = %+v", get)
	}
	if byKey["iam:CreateUser"].Risk != "critical" {
		t.Fatalf("iam:CreateUser risk = %q, want critical", byKey["iam:CreateUser"].Risk)
	}
	t.Logf("parsed fact: principal=%s service=%s action=%s resource=%s risk=%s", get.Principal, get.Service, get.Action, get.Resource, get.Risk)
}

// TestAWSCapabilitiesMissingBinarySkips proves a missing binary degrades to a
// note instead of an error.
func TestAWSCapabilitiesMissingBinarySkips(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cfg := awsCapabilityConfig{
		Profile:     "p",
		Engine:      "cloudfox",
		AccessKeyID: awsKeyForAccount("123456789012"),
	}
	res, err := runAWSCapabilities(context.Background(), cfg, nil)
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

// TestAWSCapabilitiesMalformedJSONDegrades proves malformed or partial JSON
// yields no facts and does not panic.
func TestAWSCapabilitiesMalformedJSONDegrades(t *testing.T) {
	for _, doc := range []string{`{"permissions":[`, `[{"permissions":["s3:GetObj`, `{`} {
		if got := parseAWSCapabilityFacts(doc, nil, "cloudfox"); len(got) != 0 {
			t.Fatalf("malformed %q produced %d facts", doc, len(got))
		}
	}
	if got := parseAWSCapabilityFacts("", nil, "cloudfox"); len(got) != 0 {
		t.Fatalf("empty output produced %d facts", len(got))
	}
}

// TestAWSCapabilitiesFactRecord verifies the fact payload fields.
func TestAWSCapabilitiesFactRecord(t *testing.T) {
	rec := &captureFactRecorder{}
	facts := []awsCapabilityFact{{
		Principal: "arn:aws:iam::123456789012:user/tester",
		Service:   "s3",
		Action:    "GetObject",
		Resource:  "arn:aws:s3:::bucket",
		Risk:      "high",
		Source:    "cloudfox",
	}}
	ids, err := recordAWSCapabilityFacts(rec, facts, []int64{7})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(ids) != 1 || len(rec.payloads) != 1 {
		t.Fatalf("ids=%v payloads=%d", ids, len(rec.payloads))
	}
	p := rec.payloads[0]
	if p["kind"] != awsCapabilityFactKind || p["service"] != "s3" || p["action"] != "GetObject" || p["risk"] != "high" {
		t.Fatalf("payload = %v", p)
	}
	if p["principal"] != facts[0].Principal || p["resource"] != facts[0].Resource {
		t.Fatalf("payload lost principal/resource: %v", p)
	}
}

// TestAWSCapabilitiesMasking proves no secret access key, session token or full
// access key id can reach the tool payload or a redacted note.
func TestAWSCapabilitiesMasking(t *testing.T) {
	keyID := awsKeyForAccount("123456789012")
	creds := awsCreds{AccessKeyID: keyID, SecretAccessKey: "SECRET-ACCESS-VALUE", SessionToken: "SESSION-TOKEN-VALUE"}
	res := awsCapabilityResult{
		Engine:    "cloudfox",
		Profile:   "p",
		AccountID: "123456789012",
		Notes:     []string{"tool output was SECRET-ACCESS-VALUE / SESSION-TOKEN-VALUE / " + keyID},
		rawOutput: "SECRET-ACCESS-VALUE SESSION-TOKEN-VALUE " + keyID,
	}
	payload := buildAWSCapabilityPayload(res, []int64{1}, nil, creds)
	blob, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, secret := range []string{"SECRET-ACCESS-VALUE", "SESSION-TOKEN-VALUE", keyID} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool payload leaked %q: %s", secret, text)
		}
	}
	redacted := redactAWSCapabilityText(res.rawOutput, creds)
	for _, secret := range []string{"SECRET-ACCESS-VALUE", "SESSION-TOKEN-VALUE", keyID} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text leaked %q: %s", secret, redacted)
		}
	}
}

// TestAWSCapabilitiesAWSPEASArgs pins the non-interactive, offline argv.
func TestAWSCapabilitiesAWSPEASArgs(t *testing.T) {
	argv := buildAWSPEASArgv("/vendor/AWSPEAS.py", "prof", "s3,iam", "us-east-1", "/tmp/out.json")
	joined := strings.Join(argv, " ")
	for _, want := range []string{"--profile prof", "--no-update-rules", "--no-ask", "--out-json-path /tmp/out.json", "--region us-east-1", "--aws-services s3,iam"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q missing %q", joined, want)
		}
	}
}

// TestAWSCapabilitiesWiring proves the real production assembly seeds the tool
// once, worker-bound, and hostTools injects it.
func TestAWSCapabilitiesWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()
	deleteRow := func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, "aws_capabilities") }
	deleteRow()
	t.Cleanup(deleteRow)

	s := &Server{m: &Manager{pg: pg}}
	for i := 0; i < 2; i++ {
		if err := s.seedAWSCapabilityTool(); err != nil {
			t.Fatalf("seed attempt %d: %v", i, err)
		}
	}
	var seeded int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, "aws_capabilities").Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	if seeded != 1 {
		t.Fatalf("rows = %d, want 1 (SeedTool idempotent)", seeded)
	}
	row, err := pg.GetTool("aws_capabilities")
	if err != nil || row == nil {
		t.Fatalf("row missing: %v", err)
	}
	if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
		t.Fatalf("seeded system=%v enabled=%v agents=%v, want true/true/[worker]", row.System, row.Enabled, row.Agents)
	}
	host, _ := s.hostTools()
	if _, ok := names(host)["aws_capabilities"]; !ok {
		t.Fatal("hostTools does not inject aws_capabilities")
	}
}

type captureFactRecorder struct {
	payloads []map[string]any
}

func (r *captureFactRecorder) AddNode(kind string, payload map[string]any, _ int, _, _ string, _ []int64) (int64, error) {
	r.payloads = append(r.payloads, payload)
	return int64(len(r.payloads)), nil
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

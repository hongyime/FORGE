package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"forge/agent"
	"forge/agent/recipes"
	"forge/db"
)

func authProtocolTask(t *testing.T) (*Server, *Task, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Check auth posture", "")
	return &Server{m: m}, task, mustTaskID(t, task.ID)
}

func TestHTTPPostureReportsCookieAndCORSMatrix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "SUPERSECRETSESSION", Path: "/"})
		w.Header().Set("Access-Control-Allow-Origin", "https://forge-probe.invalid")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	s, task, taskID := authProtocolTask(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	raw, _ := json.Marshal(map[string]any{"urls": []string{server.URL + "/"}, "max_per_host": 1})
	res, err := s.httpPostureTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out struct {
		Matrix []httpPostureMatrix `json:"matrix"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Matrix) != 1 {
		t.Fatalf("matrix = %d rows, want 1", len(out.Matrix))
	}
	row := out.Matrix[0]
	issues := strings.Join(row.Issues, ",")
	for _, want := range []string{"cookie_missing_secure:session", "cookie_missing_httponly:session", "cors_origin_reflected", "cors_credentials_with_reflection", "clickjacking_unprotected", "hsts_missing"} {
		if !strings.Contains(issues, want) {
			t.Fatalf("issues = %v, missing %q", row.Issues, want)
		}
	}
	facts, _ := task.Store.ListByKind(db.KindFact, 20)
	found := false
	for _, n := range facts {
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil || payload["kind"] != "http_posture" {
			continue
		}
		found = true
		if payload["llm_calls"] != float64(0) {
			t.Fatalf("http_posture fact llm_calls = %v, want 0", payload["llm_calls"])
		}
		rawPayload, _ := json.Marshal(payload)
		if strings.Contains(string(rawPayload), "SUPERSECRETSESSION") {
			t.Fatalf("http_posture fact leaked the cookie value: %s", rawPayload)
		}
	}
	if !found {
		t.Fatal("no http_posture fact recorded")
	}
}

func TestHTTPPostureBoundedRequests(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	s, _, taskID := authProtocolTask(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	var urls []string
	for i := 0; i < 5; i++ {
		urls = append(urls, server.URL+"/page")
	}
	raw, _ := json.Marshal(map[string]any{"urls": urls, "max_per_host": 2})
	if _, err := s.httpPostureTool().Call(ctx, raw, nil); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&requests); got > 2 {
		t.Fatalf("requests = %d, want <= max_per_host 2", got)
	}
}

func TestJWTAlgConfusionDetected(t *testing.T) {
	s, task, taskID := authProtocolTask(t)
	if _, err := s.m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://jwt.example.test", TaskID: taskID,
	}); err != nil {
		t.Fatal(err)
	}
	const rawToken = "SECRETTOKEN123456"
	output := "VULNERABLE: alg:none accepted token=" + rawToken
	count, err := s.recordJWTAlgConfusion(context.Background(), taskID, output)
	if err != nil || count != 1 {
		t.Fatalf("count=%d err=%v, want one finding", count, err)
	}
	findings, _ := task.Store.ListByKind(db.KindFinding, 10)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	var payload map[string]any
	_ = json.Unmarshal(findings[0].Payload, &payload)
	evidence, _ := payload["evidence"].(string)
	if strings.Contains(evidence, rawToken) {
		t.Fatalf("finding evidence leaked the token: %q", evidence)
	}
}

func TestBrowserChecksSkipWithoutPlaywright(t *testing.T) {
	set, err := recipes.LoadSkill(skillsDir(), "auth-browser-recipes")
	if err != nil {
		t.Fatalf("load auth-browser-recipes: %v", err)
	}
	var rec recipes.Recipe
	for _, candidate := range set.Recipes() {
		if candidate.ID == "browser-auth-checks" {
			rec = candidate
		}
	}
	if rec.ID == "" {
		t.Fatal("browser-auth-checks recipe missing")
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "browser_skipped=binary-absent" }}
	res, err := recipes.RunWithTransport(context.Background(), calls.invoker(t), nil, rec, map[string]any{
		"url": "https://example.test", "task_id": "1",
	})
	if err != nil {
		t.Fatalf("run browser recipe: %v", err)
	}
	skipped := false
	for _, step := range res.Steps {
		if browserCheckSkipped(step.Output) {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("no browser skip marker in %+v", res.Steps)
	}
	if res.LLMCalls != 0 {
		t.Fatalf("llm_calls = %d, want 0", res.LLMCalls)
	}
}

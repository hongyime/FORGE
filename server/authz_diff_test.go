package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

func authzCall(t *testing.T, s *Server, taskID int64, args map[string]any) actool.Result {
	t.Helper()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	raw, _ := json.Marshal(args)
	res, err := s.authzDiffTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("authz_diff call: %v", err)
	}
	return res
}

func TestAuthzDiffDetectsCrossTenantRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := r.Header.Get("X-Identity")
		_ = json.NewEncoder(w).Encode(map[string]any{"tenant": tenant, "item": "secret"})
	}))
	defer server.Close()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Check tenant isolation", "")
	taskID := mustTaskID(t, task.ID)

	res := authzCall(t, &Server{m: m}, taskID, map[string]any{
		"url": server.URL + "/item/1", "method": "GET",
		"identity_a": map[string]any{"label": "tenant-a", "headers": map[string]string{"X-Identity": "a"}},
		"identity_b": map[string]any{"label": "tenant-b", "headers": map[string]string{"X-Identity": "b"}},
	})
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out struct {
		Differential bool  `json:"differential"`
		FindingID    int64 `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Differential || out.FindingID == 0 {
		t.Fatalf("result = %s, want a differential finding", res.Flatten())
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %d err=%v, want 1", len(findings), err)
	}
	facts, _ := task.Store.ListByKind(db.KindFact, 20)
	zero := false
	for _, n := range facts {
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil && payload["kind"] == "authz_diff" && payload["llm_calls"] == float64(0) {
			zero = true
		}
	}
	if !zero {
		t.Fatal("authz_diff fact did not record llm_calls=0")
	}
}

func TestAuthzDiffNegativeCase(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tenant":"shared","item":"public"}`))
	}))
	defer server.Close()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Check tenant isolation", "")
	res := authzCall(t, &Server{m: m}, mustTaskID(t, task.ID), map[string]any{
		"url": server.URL + "/item/1", "method": "GET",
		"identity_a": map[string]any{"label": "a"},
		"identity_b": map[string]any{"label": "b"},
	})
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"differential":false`) {
		t.Fatalf("result = %s, want differential=false", res.Flatten())
	}
	findings, _ := task.Store.ListByKind(db.KindFinding, 10)
	if len(findings) != 0 {
		t.Fatalf("findings = %d, want none for identical bodies", len(findings))
	}
	facts, _ := task.Store.ListByKind(db.KindFact, 20)
	found := false
	for _, n := range facts {
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil && payload["kind"] == "authz_diff" && payload["status"] == "negative" {
			found = true
		}
	}
	if !found {
		t.Fatal("no negative authz_diff fact recorded")
	}
}

func TestAuthzDiffRefusesWithoutTwoIdentities(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Check tenant isolation", "")
	res := authzCall(t, &Server{m: m}, mustTaskID(t, task.ID), map[string]any{
		"url": "http://127.0.0.1:1/item", "method": "GET",
		"identity_a": map[string]any{"label": "a"},
	})
	if !res.IsError {
		t.Fatalf("result = %s, want a refusal without two identities", res.Flatten())
	}
}

func TestAuthzDiffExcludesUnsafeMethods(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Check tenant isolation", "")
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		res := authzCall(t, &Server{m: m}, mustTaskID(t, task.ID), map[string]any{
			"url": server.URL + "/state", "method": method,
			"identity_a": map[string]any{"label": "a"},
			"identity_b": map[string]any{"label": "b"},
		})
		if res.IsError {
			t.Fatalf("%s: tool error: %s", method, res.Flatten())
		}
		if !strings.Contains(res.Flatten(), authzDiffSkipReason) {
			t.Fatalf("%s: result = %s, want the unsafe-method skip", method, res.Flatten())
		}
	}
	if requests != 0 {
		t.Fatalf("unsafe methods issued %d requests, want 0", requests)
	}
	facts, _ := task.Store.ListByKind(db.KindFact, 50)
	skipped := 0
	for _, n := range facts {
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil && payload["reason"] == authzDiffSkipReason {
			skipped++
		}
	}
	if skipped != 4 {
		t.Fatalf("skipped facts = %d, want one per unsafe method", skipped)
	}
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func mcpStatusTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return &Server{m: &Manager{pg: pg}}, pg
}

func fakeMCPHTTPServer(t *testing.T, requests *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			(*requests)++
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "fake", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{{"name": "echo", "description": "Echo back"}}}
		default:
			http.Error(w, "unknown method "+req.Method, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func saveMCPViaHandler(t *testing.T, s *Server, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	s.pgSaveMCP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response body %q: %v", rec.Body.String(), err)
	}
	return rec.Code, out
}

func mcpTestName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("mcp_status_%s_%d", strings.ReplaceAll(t.Name(), "/", "_"), time.Now().UnixNano())
}

func TestMCPDiscoveryOnEnableStatus(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	fake := fakeMCPHTTPServer(t, nil)
	name := mcpTestName(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	// Given: a server added while disabled.
	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "http", "url": fake.URL, "enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("add status = %d (%v)", code, out)
	}
	id := int64(out["id"].(float64))
	if out["status"] != db.MCPStatusUnknown {
		t.Fatalf("add status field = %v, want %s", out["status"], db.MCPStatusUnknown)
	}
	row, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != db.MCPStatusUnknown || len(row.Tools) != 0 {
		t.Fatalf("disabled add should stay undiscovered: status=%q tools=%v", row.Status, row.Tools)
	}

	// When: the same server is toggled on.
	code, out = saveMCPViaHandler(t, s, map[string]any{
		"id": id, "name": name, "transport": "http", "url": fake.URL, "enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("enable status = %d (%v)", code, out)
	}

	// Then: discovery ran, the row reports ok with the tool, and the response carries it.
	if out["status"] != db.MCPStatusOK {
		t.Fatalf("enable response status = %v, want %s (msg %v)", out["status"], db.MCPStatusOK, out["status_message"])
	}
	row, err = pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != db.MCPStatusOK {
		t.Fatalf("row status = %q, want ok (msg %q)", row.Status, row.StatusMessage)
	}
	if row.StatusAt == nil {
		t.Fatal("status_at should be set after discovery")
	}
	if len(row.Tools) != 1 || !strings.Contains(row.Tools[0], "echo") {
		t.Fatalf("tools after enable = %v, want the fake echo tool", row.Tools)
	}
}

func TestMCPDiscoveryErrorStatus(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	name := mcpTestName(t)
	missing := filepath.Join(t.TempDir(), "missing-mcp-binary")
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	// Given: a server whose command does not exist, added while disabled.
	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "stdio", "command": missing, "enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("add status = %d (%v)", code, out)
	}
	id := int64(out["id"].(float64))

	// When: it is toggled on and discovery fails.
	code, out = saveMCPViaHandler(t, s, map[string]any{
		"id": id, "name": name, "transport": "stdio", "command": missing, "enabled": true,
	})

	// Then: the failure is recorded and returned, not only logged.
	if code != http.StatusOK {
		t.Fatalf("enable status = %d (%v)", code, out)
	}
	if out["status"] != db.MCPStatusError {
		t.Fatalf("enable response status = %v, want %s", out["status"], db.MCPStatusError)
	}
	msg, _ := out["status_message"].(string)
	if strings.TrimSpace(msg) == "" {
		t.Fatal("status_message should carry the discovery failure")
	}
	row, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != db.MCPStatusError || strings.TrimSpace(row.StatusMessage) == "" {
		t.Fatalf("row status = %q msg = %q, want error with a message", row.Status, row.StatusMessage)
	}

	// And: the refresh path reuses the same discovery and surfaces the error.
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/mcp/%d/refresh", id), nil)
	req.SetPathValue("id", fmt.Sprint(id))
	rec := httptest.NewRecorder()
	s.pgRefreshMCP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("refresh status = %d (%s), want 502", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("refresh body should carry the failure: %s", rec.Body.String())
	}
}

func TestMCPConnectionChangeClearsStaleDiscovery(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	fake := fakeMCPHTTPServer(t, nil)
	name := mcpTestName(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "http", "url": fake.URL, "enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("create status = %d (%v)", code, out)
	}
	id := int64(out["id"].(float64))

	code, out = saveMCPViaHandler(t, s, map[string]any{
		"id": id, "name": name, "transport": "stdio", "command": filepath.Join(t.TempDir(), "missing"), "enabled": true,
	})
	if code != http.StatusOK || out["status"] != db.MCPStatusError {
		t.Fatalf("changed server response = %d (%v), want recorded discovery error", code, out)
	}
	row, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != db.MCPStatusError || len(row.Tools) != 0 {
		t.Fatalf("stale discovery survived config change: status=%q tools=%v", row.Status, row.Tools)
	}
}

func TestMCPProgrammaticConnectionChangeRediscovery(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	fake := fakeMCPHTTPServer(t, nil)
	name := mcpTestName(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "http", "url": fake.URL, "enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("create status = %d (%v)", code, out)
	}
	id := int64(out["id"].(float64))

	raw, err := json.Marshal(map[string]any{
		"id": id, "name": name, "transport": "stdio",
		"command": filepath.Join(t.TempDir(), "missing"), "enabled": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.toolUpdateMCP().Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("programmatic update = %q, err = %v", result.Flatten(), err)
	}
	row, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != db.MCPStatusError || len(row.Tools) != 0 {
		t.Fatalf("programmatic update did not rediscover: status=%q tools=%v", row.Status, row.Tools)
	}
}

func TestMCPProgrammaticNameUpdateWithOmittedArgsDoesNotRediscover(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	requests := 0
	fake := fakeMCPHTTPServer(t, &requests)
	name := mcpTestName(t)
	var id int64
	t.Cleanup(func() {
		if id != 0 {
			_, _ = pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id)
		}
	})

	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "http", "url": fake.URL, "enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("create status = %d (%v)", code, out)
	}
	id = int64(out["id"].(float64))
	before, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if before.StatusAt == nil || len(before.Tools) != 1 {
		t.Fatalf("create did not discover tools: status_at=%v tools=%v", before.StatusAt, before.Tools)
	}
	requestsBefore := requests

	raw, err := json.Marshal(map[string]any{
		"id": id, "name": name + " renamed", "transport": "http", "url": fake.URL, "enabled": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.toolUpdateMCP().Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("programmatic update = %q, err = %v", result.Flatten(), err)
	}

	row, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Name != name+" renamed" || row.Status != db.MCPStatusOK || len(row.Tools) != 1 || row.StatusAt == nil || !row.StatusAt.Equal(*before.StatusAt) || requests != requestsBefore {
		t.Fatalf("name-only update rediscovered or cleared data: status=%q status_at=%v tools=%v requests=%d want=%d", row.Status, row.StatusAt, row.Tools, requests, requestsBefore)
	}
}

func TestMCPListMasksEnvironmentAndOmittedUpdateRetainsIt(t *testing.T) {
	s, pg := mcpStatusTestServer(t)
	name := mcpTestName(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	code, out := saveMCPViaHandler(t, s, map[string]any{
		"name": name, "transport": "stdio", "command": "echo", "enabled": false,
		"env": map[string]string{"Authorization": "Bearer private-token"},
	})
	if code != http.StatusOK {
		t.Fatalf("create status = %d (%v)", code, out)
	}
	id := int64(out["id"].(float64))

	rec := httptest.NewRecorder()
	s.pgListMCP(rec, httptest.NewRequest(http.MethodGet, "/api/mcp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "private-token") || strings.Contains(rec.Body.String(), `"env"`) {
		t.Fatalf("MCP list leaked environment: %s", rec.Body.String())
	}

	code, out = saveMCPViaHandler(t, s, map[string]any{
		"id": id, "name": name, "transport": "stdio", "command": "echo updated", "enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("update status = %d (%v)", code, out)
	}
	stored, err := pg.GetMCP(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored.Env), "private-token") {
		t.Fatalf("omitted environment was not retained: %s", stored.Env)
	}
}

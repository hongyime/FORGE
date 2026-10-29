package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
	"forge/internal/norma/permission"
)

func tunnelCall(t *testing.T, ctx context.Context, in map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Server{}).tunnelTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res.Flatten(), res.IsError
}

func TestTunnelToolSchema(t *testing.T) {
	tool := (&Server{}).tunnelTool()
	if tool.Name() != "tunnel" {
		t.Fatalf("name = %q, want tunnel", tool.Name())
	}
	schema := tool.InputSchema()
	if schema["type"] != "object" {
		t.Fatalf("schema type = %v", schema["type"])
	}
	props, _ := schema["properties"].(map[string]any)
	for _, key := range []string{"action", "listen", "protocol", "target", "duration_seconds", "max_sessions"} {
		if _, ok := props[key]; !ok {
			t.Fatalf("schema lacks property %q: %v", key, props)
		}
	}
	action, _ := props["action"].(map[string]any)
	if got := action["enum"].([]string); len(got) != 1 || got[0] != "listen" {
		t.Fatalf("action enum = %v", action["enum"])
	}
	protocol, _ := props["protocol"].(map[string]any)
	got := protocol["enum"].([]string)
	if len(got) != 2 || got[0] != "tcp" || got[1] != "udp" {
		t.Fatalf("protocol enum = %v", protocol["enum"])
	}
	required, _ := schema["required"].([]any)
	want := map[string]bool{"action": true, "listen": true, "target": true}
	for _, r := range required {
		delete(want, r.(string))
	}
	if len(want) != 0 {
		t.Fatalf("required = %v, missing %v", required, want)
	}
	duration, _ := props["duration_seconds"].(map[string]any)
	if duration["maximum"].(int) != 300 {
		t.Fatalf("duration maximum = %v, want 300", duration["maximum"])
	}
	maxSessions, _ := props["max_sessions"].(map[string]any)
	if maxSessions["maximum"].(int) != tunnelToolMaxSessionsCap {
		t.Fatalf("max_sessions maximum = %v", maxSessions["maximum"])
	}
	if dec := tool.CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{}); dec.Behavior != permission.Allow {
		t.Fatalf("permission = %v, want Allow (no approval gate)", dec.Behavior)
	}
}

func TestTunnelToolRequiresTaskContext(t *testing.T) {
	out, isErr := tunnelCall(t, context.Background(), map[string]any{
		"action": "listen", "listen": "127.0.0.1:0", "target": "127.0.0.1:9",
	})
	if !isErr || !strings.Contains(out, "task context") {
		t.Fatalf("result = %q (error=%v), want a task-context rejection", out, isErr)
	}
}

func TestTunnelToolRejectsBadInput(t *testing.T) {
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})
	cases := []map[string]any{
		{"action": "connect", "listen": "127.0.0.1:0", "target": "127.0.0.1:9"},
		{"action": "listen", "listen": "nope", "target": "127.0.0.1:9"},
		{"action": "listen", "listen": "127.0.0.1:0", "target": "nope"},
		{"action": "listen", "listen": "127.0.0.1:0", "target": "127.0.0.1:9", "protocol": "sctp"},
		{"action": "listen", "listen": "127.0.0.1:0", "target": "127.0.0.1:9", "duration_seconds": 301},
		{"action": "listen", "listen": "127.0.0.1:0", "target": "127.0.0.1:9", "max_sessions": 17},
	}
	for _, in := range cases {
		if out, isErr := tunnelCall(t, ctx, in); !isErr {
			t.Errorf("input %v accepted: %s", in, out)
		}
	}
}

func TestTunnelToolNeverLeaksToken(t *testing.T) {
	const token = "operator-token-sentinel"
	t.Setenv("FORGE_TUNNEL_TOKEN", token)
	// Port 1 refuses immediately; no server or PG needed.
	t.Setenv("FORGE_TUNNEL_URL", "ws://127.0.0.1:1/api/tunnel/ws")
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})
	out, isErr := tunnelCall(t, ctx, map[string]any{
		"action": "listen", "listen": "127.0.0.1:0", "target": "127.0.0.1:9", "duration_seconds": 1,
	})
	if !isErr {
		t.Fatalf("dial to an unreachable endpoint succeeded: %s", out)
	}
	if strings.Contains(out, token) {
		t.Fatalf("tool output leaked the operator token: %s", out)
	}
}

func TestTunnelToolIsWorkerBoundByDefault(t *testing.T) {
	if len(tunnelToolDefaultAgents) != 1 || tunnelToolDefaultAgents[0] != "worker" {
		t.Fatalf("default agents = %v, want [worker] (tunnel must not be global)", tunnelToolDefaultAgents)
	}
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
	prev, _ := pg.GetTool("tunnel")
	t.Cleanup(func() {
		if prev != nil {
			_ = pg.UpsertToolForce(prev.Key, prev.Description, prev.Schema, mustJSON(prev.Agents))
		} else {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key='tunnel'`)
		}
	})
	if prev != nil {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key='tunnel'`)
	}
	if err := s.seedTunnelTool(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := s.seedTunnelTool(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key='tunnel'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want 1 (SeedTool must be idempotent)", rows)
	}
	row, err := pg.GetTool("tunnel")
	if err != nil || row == nil {
		t.Fatalf("seeded row missing: %v", err)
	}
	if len(row.Agents) != 1 || row.Agents[0] != "worker" {
		t.Fatalf("default binding = %v, want [worker]", row.Agents)
	}
}

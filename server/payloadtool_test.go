package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"forge/db"
	"forge/internal/norma/permission"
)

func payloadCall(t *testing.T, in map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Server{}).payloadGenerateTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res.Flatten(), res.IsError
}

func TestPayloadTemplatesRenderWithinBounds(t *testing.T) {
	for _, tpl := range payloadTemplates {
		t.Run(tpl.Name, func(t *testing.T) {
			first, err := renderPayloadTemplate(tpl, "10.0.0.5", 4444)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			second, err := renderPayloadTemplate(tpl, "10.0.0.5", 4444)
			if err != nil {
				t.Fatalf("render again: %v", err)
			}
			if first != second {
				t.Fatalf("render is not deterministic:\n%q\n%q", first, second)
			}
			if len(first) == 0 || len(first) > MaxPayloadBytes {
				t.Fatalf("rendered %d bytes, want 1..%d", len(first), MaxPayloadBytes)
			}
			if strings.Contains(first, "{lhost}") || strings.Contains(first, "{lport}") {
				t.Fatalf("unresolved placeholder in %q", first)
			}
			if strings.ContainsAny(first, "\r\n") {
				t.Fatalf("rendered multiple lines: %q", first)
			}
			if !strings.Contains(first, "10.0.0.5") && !strings.Contains(first, "4444") {
				t.Fatalf("rendered template lost both substitutions: %q", first)
			}
		})
	}
}

func TestPayloadGenerateEmitsOnlyDeclaredTemplates(t *testing.T) {
	out, isErr := payloadCall(t, map[string]any{
		"template": "sh-reverse-tcp",
		"lhost":    "10.0.0.5",
		"lport":    4444,
	})
	if isErr {
		t.Fatalf("declared template rejected: %s", out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, out)
	}
	content, _ := got["content"].(string)
	if content == "" || !strings.Contains(content, "10.0.0.5") || !strings.Contains(content, "4444") {
		t.Fatalf("content = %q, want the rendered template", content)
	}
	sum := sha256.Sum256([]byte(content))
	if got["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %v, want the content digest", got["sha256"])
	}
	if got["bytes"].(float64) != float64(len(content)) {
		t.Fatalf("bytes = %v, want %d", got["bytes"], len(content))
	}
	if got["max_bytes"].(float64) != float64(MaxPayloadBytes) {
		t.Fatalf("max_bytes = %v, want %d", got["max_bytes"], MaxPayloadBytes)
	}

	out, isErr = payloadCall(t, map[string]any{
		"template": "arbitrary-shellcode",
		"lhost":    "10.0.0.5",
		"lport":    4444,
	})
	if !isErr {
		t.Fatalf("unknown template was accepted: %s", out)
	}
	for _, name := range payloadTemplateNames() {
		if !strings.Contains(out, name) {
			t.Fatalf("rejection does not list declared template %q: %s", name, out)
		}
	}
}

func TestPayloadGenerateRejectsHostileInputAndPorts(t *testing.T) {
	badHosts := []string{
		"", "127.0.0.1;id", "$(id)", "a b", "host/path", strings.Repeat("a", 300),
		"-bad.example", "bad-.example",
	}
	for _, host := range badHosts {
		out, isErr := payloadCall(t, map[string]any{
			"template": "sh-reverse-tcp", "lhost": host, "lport": 4444,
		})
		if !isErr {
			t.Errorf("host %q accepted: %s", host, out)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		out, isErr := payloadCall(t, map[string]any{
			"template": "sh-reverse-tcp", "lhost": "10.0.0.5", "lport": port,
		})
		if !isErr {
			t.Errorf("port %d accepted: %s", port, out)
		}
	}
	// IPv6 literals are valid hosts, not command injection.
	if _, isErr := payloadCall(t, map[string]any{
		"template": "sh-reverse-tcp", "lhost": "2001:db8::1", "lport": 4444,
	}); isErr {
		t.Fatal("IPv6 literal rejected")
	}
}

func TestPayloadGenerateRunsWithNoApprovalGate(t *testing.T) {
	tool := (&Server{}).payloadGenerateTool()
	dec := tool.CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{})
	if dec.Behavior != permission.Allow {
		t.Fatalf("permission = %v, want Allow (no approval gate)", dec.Behavior)
	}
}

func TestPayloadToolIsWorkerBoundByDefault(t *testing.T) {
	if len(payloadToolDefaultAgents) != 1 || payloadToolDefaultAgents[0] != "worker" {
		t.Fatalf("default agents = %v, want [worker] (payload generation must not be global)", payloadToolDefaultAgents)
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
	prev, _ := pg.GetTool("payload_generate")
	t.Cleanup(func() {
		if prev != nil {
			_ = pg.UpsertToolForce(prev.Key, prev.Description, prev.Schema, mustJSON(prev.Agents))
		} else {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key='payload_generate'`)
		}
	})
	if prev != nil {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key='payload_generate'`)
	}
	if err := s.seedPayloadTools(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := s.seedPayloadTools(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key='payload_generate'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want 1 (SeedTool must be idempotent)", rows)
	}
	row, err := pg.GetTool("payload_generate")
	if err != nil || row == nil {
		t.Fatalf("seeded row missing: %v", err)
	}
	if !contains(row.Agents, "worker") {
		t.Fatalf("default binding = %v, want worker", row.Agents)
	}
	for _, agent := range row.Agents {
		if agent != "worker" {
			t.Fatalf("default binding = %v, want worker only", row.Agents)
		}
	}
}

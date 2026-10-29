package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
)

// TestEgressProbeToolRecordsFactAndExposesCommand drives the worker tool end to
// end against a real local listener: the result exposes the identical probe
// command and the open verdict lands as an exploration fact on the task graph.
func TestEgressProbeToolRecordsFactAndExposesCommand(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("coreutils timeout not available")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Establish a foothold shell", "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	target := fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: mustTaskID(t, task.ID)})
	raw, _ := json.Marshal(map[string]any{"targets": []string{target}, "timeout_seconds": 2})
	res, err := (&Server{m: m}).egressProbeTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out struct {
		Egress       string  `json:"egress"`
		Mode         string  `json:"mode"`
		ProbeCommand string  `json:"probe_command"`
		FactIDs      []int64 `json:"fact_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result json: %v (%s)", err, res.Flatten())
	}
	if out.Egress != EgressOpen || out.Mode != TunnelModeReverse {
		t.Fatalf("result = %+v, want egress open / mode reverse", out)
	}
	if !strings.Contains(out.ProbeCommand, target) {
		t.Fatalf("probe_command does not carry the probed target %q: %q", target, out.ProbeCommand)
	}
	if len(out.FactIDs) == 0 {
		t.Fatal("no fact ids returned")
	}

	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatalf("list facts: %v", err)
	}
	for _, n := range facts {
		var payload struct {
			Egress string `json:"egress"`
			Mode   string `json:"mode"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil || payload.Egress == "" {
			continue
		}
		if payload.Egress == EgressOpen && payload.Mode == TunnelModeReverse {
			return // the egress_probe fact is on the task graph
		}
	}
	t.Fatal("no recorded egress:open/reverse fact found on the task graph")
}

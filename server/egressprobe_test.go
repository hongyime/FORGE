package server

import (
	"context"
	"encoding/json"
	"net"
	"os/exec"
	"testing"
	"time"

	"forge/db"
)

func TestSelectTunnelModeMatrix(t *testing.T) {
	cases := []struct {
		name     string
		egress   string
		internal bool
		want     string
	}{
		{"open egress selects reverse", EgressOpen, true, TunnelModeReverse},
		{"filtered egress with internal segment selects bind", EgressFiltered, true, TunnelModeBind},
		{"filtered egress without internal segment selects nothing", EgressFiltered, false, TunnelModeNone},
		{"unknown egress selects nothing", EgressUnknown, true, TunnelModeNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SelectTunnelMode(tc.egress, tc.internal); got != tc.want {
				t.Fatalf("SelectTunnelMode(%q, %v) = %q, want %q", tc.egress, tc.internal, got, tc.want)
			}
		})
	}
}

// fakeFactRecorder captures the payload the probe writes without a database.
type fakeFactRecorder struct {
	payloads []map[string]any
}

func (f *fakeFactRecorder) AddNode(_ string, payload map[string]any, _ int, _, _ string, _ []int64) (int64, error) {
	f.payloads = append(f.payloads, payload)
	return int64(len(f.payloads)), nil
}

func TestEgressProbeAgainstFakeTargets(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("coreutils timeout not available")
	}
	listen := startProbeListener(t)
	closed := closedProbePort(t)

	filtered, err := RunEgressProbe(context.Background(), EgressProbeSpec{
		Egress:   []ProbeTarget{{Host: "127.0.0.1", Port: closed}},
		Internal: []ProbeTarget{{Host: "127.0.0.1", Port: listen}},
		Timeout:  time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("filtered probe: %v", err)
	}
	if filtered.Egress != EgressFiltered || filtered.Internal != InternalReachable || filtered.Mode != TunnelModeBind {
		t.Fatalf("filtered result = %+v, want egress=filtered internal=reachable mode=bind", filtered)
	}
	rec := &fakeFactRecorder{}
	ids, err := filtered.Record(rec, nil)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(ids) != 2 || len(rec.payloads) != 2 {
		t.Fatalf("recorded %d ids / %d facts, want 2/2", len(ids), len(rec.payloads))
	}
	egressFact := rec.payloads[0]
	if egressFact["summary"] != "egress: filtered" {
		t.Fatalf("egress fact summary = %v, want egress: filtered", egressFact["summary"])
	}
	if egressFact["egress"] != EgressFiltered || egressFact["mode"] != TunnelModeBind || egressFact["internal_reachable"] != true {
		t.Fatalf("egress fact payload = %v, want filtered/bind/internal_reachable", egressFact)
	}

	open, err := RunEgressProbe(context.Background(), EgressProbeSpec{
		Egress:  []ProbeTarget{{Host: "127.0.0.1", Port: listen}},
		Timeout: time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("open probe: %v", err)
	}
	if open.Egress != EgressOpen || open.Mode != TunnelModeReverse {
		t.Fatalf("open result = %+v, want egress=open mode=reverse", open)
	}
	openRec := &fakeFactRecorder{}
	if _, err := open.Record(openRec, nil); err != nil {
		t.Fatalf("record open: %v", err)
	}
	if len(openRec.payloads) != 1 || openRec.payloads[0]["summary"] != "egress: open" {
		t.Fatalf("open fact = %v, want a single egress: open fact", openRec.payloads)
	}
}

func TestRuleStateEgressTokens(t *testing.T) {
	fact := func(payload map[string]any) *db.Node {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return &db.Node{Payload: raw}
	}
	cases := []struct {
		name   string
		facts  []*db.Node
		want   []string
		absent []string
	}{
		{
			name:   "no egress fact is explicitly unknown",
			want:   []string{"egress-unknown", "shell-mode-none"},
			absent: []string{"egress-probed", "shell-mode-active"},
		},
		{
			name:   "open egress makes the reverse mode actionable",
			facts:  []*db.Node{fact(map[string]any{"egress": "open", "mode": "reverse"})},
			want:   []string{"egress-probed", "egress-open", "shell-mode-reverse", "shell-mode-active"},
			absent: []string{"shell-mode-bind"},
		},
		{
			name:   "filtered egress with a reachable internal segment binds",
			facts:  []*db.Node{fact(map[string]any{"egress": "filtered", "mode": "bind", "internal_reachable": true})},
			want:   []string{"egress-probed", "egress-filtered", "internal-reachable", "shell-mode-bind", "shell-mode-active"},
			absent: []string{"shell-mode-reverse"},
		},
		{
			name:   "filtered egress without an internal segment selects nothing",
			facts:  []*db.Node{fact(map[string]any{"egress": "filtered", "mode": "none"})},
			want:   []string{"egress-filtered", "shell-mode-none"},
			absent: []string{"shell-mode-active", "internal-reachable"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := ruleStateWithFacts("pivot through the foothold", nil, false, false, tc.facts)
			for _, token := range tc.want {
				if !containsPriorState(st.PriorState, token) {
					t.Fatalf("prior_state = %v, want token %q", st.PriorState, token)
				}
			}
			for _, token := range tc.absent {
				if containsPriorState(st.PriorState, token) {
					t.Fatalf("prior_state = %v, must not contain %q", st.PriorState, token)
				}
			}
		})
	}
}

func containsPriorState(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func startProbeListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedProbePort returns a port that was just released, so a connect attempt
// is refused quickly instead of hanging on a filtered address.
func closedProbePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

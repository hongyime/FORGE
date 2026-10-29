package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

// This file answers one question for the tunnel path: can this foothold open an
// outbound TCP connection? The answer is recorded as a fact ("egress: open" or
// "egress: filtered") and SelectTunnelMode turns (egress, internal reachability)
// into a tunnel mode that the shell-mode-select rule consumes. The probe is
// transport-agnostic: the shell payload is rendered once, a ProbeRunner decides
// where it executes (locally here, or on a foothold through the existing Bash
// path), and Go owns parsing. Every destination gets one attempt, so the probe
// is bounded.

const (
	EgressOpen     = "open"
	EgressFiltered = "filtered"
	EgressUnknown  = "unknown"

	InternalReachable   = "reachable"
	InternalUnreachable = "unreachable"
)

// Shell transport modes selected by SelectTunnelMode.
const (
	TunnelModeReverse = "reverse"
	TunnelModeBind    = "bind"
	TunnelModeNone    = "none"
)

const (
	egressLinePrefix      = "forge-egress"
	internalLinePrefix    = "forge-internal"
	egressProbeTimeout    = 3 * time.Second
	egressProbeMaxTimeout = 10 * time.Second
	egressProbeMaxTargets = 4
	egressProbeFactKind   = "egress"
)

// ProbeTarget is one bounded TCP destination.
type ProbeTarget struct {
	Host string
	Port int
}

// EgressProbeSpec is the complete, fixed probe plan. No target is added at
// runtime and no attempt is retried.
type EgressProbeSpec struct {
	Egress   []ProbeTarget
	Internal []ProbeTarget
	Timeout  time.Duration
}

// DefaultEgressProbe probes two public resolvers on 443/53: broadly allowed
// outbound ports, so a failure means filtering rather than a blocked service.
func DefaultEgressProbe() EgressProbeSpec {
	return EgressProbeSpec{
		Egress: []ProbeTarget{
			{Host: "1.1.1.1", Port: 443},
			{Host: "8.8.8.8", Port: 53},
		},
		Timeout: egressProbeTimeout,
	}
}

func (s EgressProbeSpec) withDefaults() EgressProbeSpec {
	if len(s.Egress) == 0 {
		s.Egress = DefaultEgressProbe().Egress
	}
	if s.Timeout <= 0 {
		s.Timeout = egressProbeTimeout
	}
	return s
}

// ProbeRunner executes the rendered shell payload and returns its stdout. The
// local implementation is used by tests and the tool; a target payload can pass
// the same script through the existing Bash execution path.
type ProbeRunner func(ctx context.Context, script string) (string, error)

// EgressProbeScript renders the one payload the probe executes anywhere. It
// uses bash's /dev/tcp with coreutils timeout, one connection attempt per
// destination, and prints machine-readable verdict lines for the Go parser.
func EgressProbeScript(spec EgressProbeSpec) string {
	spec = spec.withDefaults()
	secs := strconv.FormatFloat(spec.Timeout.Seconds(), 'f', -1, 64)
	var b strings.Builder
	b.WriteString("#!/bin/bash\n")
	b.WriteString("# forge egress probe: one attempt per destination, no retries\n")
	emit := func(prefix string, targets []ProbeTarget, ok, fail string) {
		for _, t := range targets {
			addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
			fmt.Fprintf(&b,
				"if timeout %s bash -c 'exec 3<>/dev/tcp/%s/%d' >/dev/null 2>&1; then echo '%s %s %s'; else echo '%s %s %s'; fi\n",
				secs, t.Host, t.Port, prefix, addr, ok, prefix, addr, fail)
		}
	}
	emit(egressLinePrefix, spec.Egress, EgressOpen, EgressFiltered)
	emit(internalLinePrefix, spec.Internal, InternalReachable, InternalUnreachable)
	return b.String()
}

// SelectTunnelMode maps the probe verdict to the tunnel placement. An open
// egress prefers a reverse client (the foothold can call home); filtered egress
// only works when an internal segment is reachable for a bind listener.
func SelectTunnelMode(egress string, reachable bool) string {
	switch egress {
	case EgressOpen:
		return TunnelModeReverse
	case EgressFiltered:
		if reachable {
			return TunnelModeBind
		}
	}
	return TunnelModeNone
}

// EgressProbeResult is the parsed outcome plus the facts it records.
type EgressProbeResult struct {
	Egress   string `json:"egress"`
	Internal string `json:"internal,omitempty"`
	Mode     string `json:"mode"`
}

// FactSummaries returns the fact summaries the probe records, newest fact
// first. An unprobed internal segment contributes no fact.
func (r EgressProbeResult) FactSummaries() []string {
	facts := []string{"egress: " + r.Egress}
	if r.Internal != "" {
		facts = append(facts, "internal: "+r.Internal)
	}
	return facts
}

type probeVerdict struct {
	kind    string
	addr    string
	verdict string
}

func parseProbeOutput(out string) []probeVerdict {
	var vs []probeVerdict
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		if f[0] != egressLinePrefix && f[0] != internalLinePrefix {
			continue
		}
		vs = append(vs, probeVerdict{kind: f[0], addr: f[1], verdict: f[2]})
	}
	return vs
}

func classifyProbe(lines []probeVerdict) (egress, internal string) {
	egress, internal = EgressUnknown, ""
	egressVerdicts, internalVerdicts := 0, 0
	for _, l := range lines {
		switch l.kind {
		case egressLinePrefix:
			egressVerdicts++
			if l.verdict == EgressOpen {
				egress = EgressOpen
			}
		case internalLinePrefix:
			internalVerdicts++
			if internal == "" {
				internal = InternalUnreachable
			}
			if l.verdict == InternalReachable {
				internal = InternalReachable
			}
		}
	}
	if egressVerdicts > 0 && egress == EgressUnknown {
		egress = EgressFiltered
	}
	return egress, internal
}

// RunEgressProbe executes the payload through run (local when nil) and parses
// its verdicts. No verdict at all is an error, never a guessed "filtered".
func RunEgressProbe(ctx context.Context, spec EgressProbeSpec, run ProbeRunner) (EgressProbeResult, error) {
	spec = spec.withDefaults()
	if run == nil {
		run = localProbeRunner
	}
	out, err := run(ctx, EgressProbeScript(spec))
	if err != nil {
		return EgressProbeResult{}, fmt.Errorf("probe failed: %w", err)
	}
	egress, internal := classifyProbe(parseProbeOutput(out))
	if egress == EgressUnknown {
		return EgressProbeResult{}, errors.New("probe produced no verdict")
	}
	return EgressProbeResult{
		Egress:   egress,
		Internal: internal,
		Mode:     SelectTunnelMode(egress, internal == InternalReachable),
	}, nil
}

func localProbeRunner(ctx context.Context, script string) (string, error) {
	out, err := exec.CommandContext(ctx, "bash", "-c", script).Output()
	return string(out), err
}

// factRecorder is the existing exploration-graph write path (db.ExplorationStore),
// narrowed so tests can observe the recorded facts without a database.
type factRecorder interface {
	AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error)
}

// Record writes the probe verdicts as exploration facts. The egress fact carries
// the machine fields rule_layer.go reads (egress/mode/internal_reachable) plus a
// human summary. A nil recorder is a no-op; a write failure is returned so the
// caller never reports a fact that was not written.
func (r EgressProbeResult) Record(rec factRecorder, anchors []int64) ([]int64, error) {
	if rec == nil {
		return nil, nil
	}
	id, err := rec.AddNode(db.KindFact, map[string]any{
		"summary":            "egress: " + r.Egress,
		"egress":             r.Egress,
		"mode":               r.Mode,
		"internal_reachable": r.Internal == InternalReachable,
		"detail":             "Bounded outbound TCP reachability probe; one attempt per destination, no retries.",
		"confidence":         "observed",
		"kind":               egressProbeFactKind,
	}, 5, "confirmed", "egress_probe", anchors)
	if err != nil {
		return nil, err
	}
	ids := []int64{id}
	if r.Internal == "" {
		return ids, nil
	}
	id, err = rec.AddNode(db.KindFact, map[string]any{
		"summary":    "internal: " + r.Internal,
		"detail":     "Bounded outbound TCP reachability probe; one attempt per destination, no retries.",
		"confidence": "observed",
		"kind":       egressProbeFactKind,
	}, 5, "confirmed", "egress_probe", anchors)
	if err != nil {
		return ids, err
	}
	return append(ids, id), nil
}

// egressProbeDefaultAgents mirrors the other worker-only host tools: the probe
// records facts for a running task, so it must never become globally bound.
var egressProbeDefaultAgents = []string{"worker"}

func (s *Server) egressProbeTools() []actool.CoreTool {
	return []actool.CoreTool{s.egressProbeTool()}
}

func (s *Server) egressProbeTool() actool.CoreTool {
	return wrTool("egress_probe",
		"Probe outbound TCP reachability from the foothold and record it as an exploration fact: egress open (at least one destination connects) or egress filtered (no destination connects). Optional internal_targets also decide whether a bind listener is viable. The fixed, bounded payload uses bash /dev/tcp with one timeout-bounded attempt per destination (max "+strconv.Itoa(egressProbeMaxTargets)+" each, no retries) and needs bash plus coreutils timeout where it runs. Returns the verdict, the selected tunnel mode (reverse/bind/none) and the recorded fact ids; the shell-mode-select rule consumes the fact on the next planning round.",
		objSchema(map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Outbound host:port destinations to test (default two public resolvers; max 4).",
			},
			"internal_targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Internal host:port segments to test for a bind listener (optional; max 4).",
			},
			"timeout_seconds": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     int(egressProbeMaxTimeout / time.Second),
				"description": "Per-destination connect bound in seconds (default 3).",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets         []string `json:"targets"`
				InternalTargets []string `json:"internal_targets"`
				TimeoutSeconds  int      `json:"timeout_seconds"`
			}
			_ = json.Unmarshal(in, &a)
			spec, err := buildEgressProbeSpec(a.Targets, a.InternalTargets, a.TimeoutSeconds)
			if err != nil {
				return actool.Errorf("egress_probe: " + err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("egress_probe: a task context is required (the verdict is recorded as a task fact)"), nil
			}
			var rec factRecorder
			if s.m != nil {
				if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t.Store != nil {
					rec = t.Store
				}
			}
			if rec == nil {
				return actool.Errorf("egress_probe: task graph is not available for recording"), nil
			}
			res, perr := RunEgressProbe(ctx, spec, nil)
			if perr != nil {
				return actool.Errorf("egress_probe: " + perr.Error()), nil
			}
			ids, rerr := res.Record(rec, nil)
			if rerr != nil {
				return actool.Errorf("egress_probe: recording the verdict failed: " + rerr.Error()), nil
			}
			return jsonResult(map[string]any{
				"egress":        res.Egress,
				"internal":      res.Internal,
				"mode":          res.Mode,
				"facts":         res.FactSummaries(),
				"fact_ids":      ids,
				"probe_command": EgressProbeScript(spec),
			})
		})
}

func buildEgressProbeSpec(rawTargets, rawInternal []string, timeoutSeconds int) (EgressProbeSpec, error) {
	spec := DefaultEgressProbe()
	if len(rawTargets) > 0 {
		targets, err := parseProbeTargets(rawTargets)
		if err != nil {
			return EgressProbeSpec{}, err
		}
		spec.Egress = targets
	}
	if len(rawInternal) > 0 {
		targets, err := parseProbeTargets(rawInternal)
		if err != nil {
			return EgressProbeSpec{}, err
		}
		spec.Internal = targets
	}
	if len(spec.Egress) > egressProbeMaxTargets || len(spec.Internal) > egressProbeMaxTargets {
		return EgressProbeSpec{}, fmt.Errorf("at most %d egress and %d internal targets are allowed", egressProbeMaxTargets, egressProbeMaxTargets)
	}
	if timeoutSeconds > 0 {
		spec.Timeout = time.Duration(timeoutSeconds) * time.Second
	}
	if spec.Timeout > egressProbeMaxTimeout {
		return EgressProbeSpec{}, fmt.Errorf("timeout_seconds exceeds the %d-second bound", int(egressProbeMaxTimeout/time.Second))
	}
	return spec, nil
}

func parseProbeTargets(raw []string) ([]ProbeTarget, error) {
	out := make([]ProbeTarget, 0, len(raw))
	for _, value := range raw {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("target %q must be host:port", value)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("target %q has an invalid port", value)
		}
		if !validProbeHost(host) {
			return nil, fmt.Errorf("target %q has an unsupported host", value)
		}
		out = append(out, ProbeTarget{Host: host, Port: port})
	}
	return out, nil
}

// validProbeHost keeps the rendered payload free of shell metacharacters.
// shortcut: IPv4 and hostnames only, /dev/tcp cannot address a raw IPv6 literal.
func validProbeHost(host string) bool {
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// seedEgressProbeTool seeds the tool with the worker-only binding (first-insert
// only, like the other host tools) so a user-edited binding survives a restart.
func (s *Server) seedEgressProbeTool() error {
	for _, t := range s.egressProbeTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(egressProbeDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

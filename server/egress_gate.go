package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"forge/db"
)

// Egress gate: before campaign admission, verify the traffic path is not the
// operator's direct residential egress and that a tunnel/proxy is actually in
// effect. Honest scope: this detects a DIRECT residential egress and a DOWN
// tunnel only when a residential baseline is configured; it does NOT classify
// an exit IP's ASN and it cannot prove a VPN is healthy without that baseline.
const (
	egressGateEnv         = "FORGE_EGRESS_GATE"
	egressGateSetting     = "egress_gate"
	egressBaselineEnv     = "FORGE_EGRESS_RESIDENTIAL_BASELINE"
	egressTunnelOKEnv     = "FORGE_EGRESS_TUNNEL_OK"
	egressAllowDirectEnv  = "FORGE_EGRESS_ALLOW_DIRECT"
	egressProbeURLDefault = "https://api.ipify.org?format=json"

	egressKindWarn     = "egress_warn"
	egressKindTunnelOK = "egress_tunnel_ok"
	egressKindAllowDir = "egress_allow_direct"
	egressKindRefused  = "egress_refused"

	// egressRefusalRemediation is attached to every enforce-mode refusal so the
	// operator sees how to fix the path. FORGE never manages the host VPN.
	egressRefusalRemediation = "configure an effective proxy, or set FORGE_EGRESS_TUNNEL_OK=1 after connecting the tunnel; set FORGE_EGRESS_RESIDENTIAL_BASELINE for leak detection; FORGE_EGRESS_ALLOW_DIRECT=1 is the last-resort off-ramp and cannot override a baseline match"
)

func egressGateMode(pg interface {
	GetSetting(string) (string, bool, error)
}) string {
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv(egressGateEnv))); raw != "" {
		switch raw {
		case "off", "warn", "enforce":
			return raw
		}
	}
	if pg != nil {
		if raw, ok, err := pg.GetSetting(egressGateSetting); err == nil && ok {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "off", "warn", "enforce":
				return strings.ToLower(strings.TrimSpace(raw))
			}
		}
	}
	if mode := strings.ToLower(strings.TrimSpace(campaignCfg().EgressGate)); mode != "" {
		return mode
	}
	return "warn"
}

// egressGateActive reports whether a probe should run. Only the explicit off
// mode skips the preflight; the default warn mode probes admission. Tests inject
// the probe and the suite-wide disable env so no real network is used.
func (s *Server) egressGateActive() bool {
	return egressGateMode(s.m.pg) != "off"
}

func (s *Server) envEgressGateSet() bool {
	if strings.TrimSpace(os.Getenv(egressGateEnv)) != "" {
		return true
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	_, ok, err := s.m.pg.GetSetting(egressGateSetting)
	return err == nil && ok
}

// defaultEgressProbe performs one bounded GET with no retries.
func defaultEgressProbe(ctx context.Context, proxyAddr string) (string, error) {
	if os.Getenv("FORGE_TEST_DISABLE_EGRESS_PROBE") == "1" {
		return "", fmt.Errorf("egress probe disabled in tests")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	if strings.TrimSpace(proxyAddr) != "" {
		parsed, err := url.Parse(proxyAddr)
		if err != nil {
			return "", err
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(parsed)}
	}
	u := strings.TrimSpace(os.Getenv("FORGE_EGRESS_PROBE_URL"))
	if u == "" {
		u = egressProbeURLDefault
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &payload) == nil && strings.TrimSpace(payload.IP) != "" {
		return strings.TrimSpace(payload.IP), nil
	}
	if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
		return trimmed, nil
	}
	return "", fmt.Errorf("egress probe: empty response")
}

func (s *Server) probeEgressIP(ctx context.Context, proxyAddr string) (string, error) {
	if s.egressProbeFn != nil {
		return s.egressProbeFn(ctx, proxyAddr)
	}
	return defaultEgressProbe(ctx, proxyAddr)
}

// egressGateCheck returns whether campaign admission may proceed. It records an
// activity row with a hashed IP, never the raw address.
func (s *Server) egressGateCheck(ctx context.Context) (bool, string) {
	if s == nil || s.m == nil {
		return true, "no_manager"
	}
	mode := egressGateMode(s.m.pg)
	if mode == "off" || !s.egressGateActive() {
		return true, "skipped"
	}
	direct, err := s.probeEgressIP(ctx, "")
	if err != nil || strings.TrimSpace(direct) == "" {
		if mode == "warn" {
			s.recordEgressActivity(egressKindWarn, "", "direct_probe_failed")
			return true, "direct_probe_failed"
		}
		return false, s.recordEgressRefusal("", "direct_probe_failed")
	}
	baseline := strings.TrimSpace(campaignCfg().EgressResidentialBaseline)
	if baseline != "" && strings.TrimSpace(direct) == baseline {
		if mode == "enforce" {
			return false, s.recordEgressRefusal(direct, "residential_baseline_match")
		}
		s.recordEgressActivity(egressKindWarn, direct, "residential_baseline_match")
		return true, "residential_baseline_match"
	}
	proxy := ""
	if s.m != nil {
		proxy = strings.TrimSpace(s.m.GlobalProxy())
	}
	proxyEffective := false
	if proxy != "" {
		proxyIP, perr := s.probeEgressIP(ctx, proxy)
		if perr == nil && strings.TrimSpace(proxyIP) != "" && strings.TrimSpace(proxyIP) != strings.TrimSpace(direct) {
			proxyEffective = true
		} else {
			// A configured proxy that resolves to the direct IP is a warning, not a
			// refusal: the operator may still be behind a tunnel.
			s.recordEgressActivity(egressKindWarn, direct, "proxy_not_effective")
			return true, "proxy_not_effective"
		}
	}
	tunnelOK := campaignCfg().EgressTunnelOK
	allowDirect := campaignCfg().EgressAllowDirect
	if mode == "warn" {
		s.recordEgressActivity(egressKindWarn, direct, "warn_mode")
		return true, "warn_mode"
	}
	if proxy != "" && proxyEffective {
		return true, "proxy_effective"
	}
	if tunnelOK {
		s.recordEgressActivity(egressKindTunnelOK, direct, "operator_attestation")
		return true, "tunnel_ok"
	}
	if allowDirect && proxy == "" && !tunnelOK {
		s.recordEgressActivity(egressKindAllowDir, direct, "allow_direct")
		return true, "allow_direct"
	}
	return false, s.recordEgressRefusal(direct, "egress_not_verified")
}

// recordEgressRefusal records the enforce-mode refusal with the remediation text
// and returns the same message for the admission caller to log/surface.
func (s *Server) recordEgressRefusal(ip, reason string) string {
	message := reason + ": " + egressRefusalRemediation
	s.recordEgressActivity(egressKindRefused, ip, message)
	return message
}

func (s *Server) recordEgressActivity(kind, ip, reason string) {
	if s == nil || s.m == nil || s.engine == nil {
		return
	}
	task := s.m.ActiveTask()
	if task == nil {
		for _, candidate := range s.m.List() {
			if candidate != nil && !isTerminalStatus(candidate.lifecycleSnapshot().Status) {
				task = candidate
				break
			}
		}
	}
	if task == nil {
		return
	}
	ipHash := "unavailable"
	if strings.TrimSpace(ip) != "" {
		ipHash = discoveryMetricKey(ip)
	}
	meta := map[string]any{
		"kind":      kind,
		"ip_hash":   ipHash,
		"reason":    reason,
		"llm_calls": 0,
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: kind, Summary: "Egress gate: " + reason, Metadata: raw})
}

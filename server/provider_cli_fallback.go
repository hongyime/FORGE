package server

import (
	"context"
	"log"
	"strings"
	"time"

	"forge/agent/cli"
	"forge/db"
)

// EnrollReadyCLIFallbacks keeps the failover chain in sync with the host's
// logged-in CLIs. On every ingest tick it enrolls each local CLI that is
// present, supported, ready (deep readiness probe says logged in) and not
// already enrolled, as a NON-default kind=cli fallback profile -- so a CLI the
// operator logs into later (e.g. `claude login`) joins the chain within one tick
// with no manual step. Adapters the operator explicitly disabled in the UI are
// suppressed (see cliFallbackSuppressed) and never re-added.
//
// It is additive and idempotent: it never changes the active profile, never
// deletes anything, and skips any adapter that already has a profile.
func (s *Server) EnrollReadyCLIFallbacks() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	if !s.m.CLIAutoFallbackEnabled() {
		return
	}
	pg := s.m.PG()

	profiles, err := pg.ListProfiles()
	if err != nil {
		return
	}
	enrolled := make(map[string]bool)
	for _, p := range profiles {
		if p.Kind == "cli" && p.CLIAdapter != "" {
			enrolled[p.CLIAdapter] = true
		}
	}
	suppressed := s.m.cliFallbackSuppressed()

	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	changed := false
	manifest, _ := cli.LoadCredentialManifest("")
	for _, d := range cli.Discover(ctx, true) { // deep=1: readiness is the gate
		if !d.KnownAdapter || !d.Supported || !d.Present {
			continue
		}
		if enrolled[d.Name] || suppressed[d.Name] {
			continue
		}
		// Only enroll a CLI we can actually use now: a logged-out CLI would be a
		// dead chain member. ready||verified mirrors the dashboard "ready" badge.
		if !d.Ready && !d.Verified {
			continue
		}
		sourceRef := d.CredentialSourceRef
		if sourceRef == "" {
			if src, ok := manifest.SourceForAdapter(d.Name); ok {
				sourceRef = src.ID
			}
		}
		if sourceRef == "" {
			sourceRef = "unbound"
		}
		if _, err := pg.SaveProfile(&db.LLMProfile{
			Name:                        "cli-" + d.Name,
			Kind:                        "cli",
			CLIAdapter:                  d.Name,
			CLIExePath:                  d.Path,
			Model:                       "default",
			Streaming:                   true,
			CredentialSource:            "cli_login",
			CredentialSourceRef:         sourceRef,
			CredentialAccountHint:       d.AccountHint,
			CredentialVerificationState: "unverified",
		}); err != nil {
			continue // a racing manual enroll (unique fingerprint) is fine
		}
		log.Printf("[llm] auto-enrolled ready CLI fallback %s (unverified)", d.Name)
		changed = true
	}
	active, _ := pg.ActiveProfile()
	if active == nil || (active.Kind == "cli" && active.CredentialVerificationState != "ready" && !active.AllowUnverifiedDispatch) || (active.Kind != "cli" && strings.TrimSpace(active.APIKey) == "") {
		if updatedProfiles, err := pg.ListProfiles(); err == nil {
			preferred := []string{cli.AdapterCodex, "claude", "opencode", "agy", "copilot", "kiro-cli"}
			byAdapter := make(map[string]*db.LLMProfile)
			for _, p := range updatedProfiles {
				if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) {
					byAdapter[p.CLIAdapter] = p
				}
			}
			var chosen *db.LLMProfile
			for _, name := range preferred {
				if p, ok := byAdapter[name]; ok {
					chosen = p
					break
				}
			}
			if chosen == nil && len(byAdapter) > 0 {
				for _, p := range byAdapter {
					chosen = p
					break
				}
			}
			if chosen != nil {
				if err := pg.SetActiveProfile(chosen.ID); err == nil {
					log.Printf("[llm] activated ready CLI profile %s as default", chosen.Name)
					changed = true
				}
			}
		}
	}
	if changed {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
		go s.reconcileConcurrency()
	}
}

// CLIAutoFallbackEnabled reports whether the ingest ticker auto-enrolls ready
// local CLIs as fallbacks. Default on.
func (m *Manager) CLIAutoFallbackEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingCLIAutoFallback, true)
}

// cliFallbackSuppressed returns the set of adapters the operator disabled in the
// UI, which the auto-enroller must not re-add.
func (m *Manager) cliFallbackSuppressed() map[string]bool {
	out := map[string]bool{}
	if m.pg == nil {
		return out
	}
	v, _, _ := m.pg.GetSetting(settingCLIFallbackSuppressed)
	for _, name := range strings.Split(v, ",") {
		if n := strings.TrimSpace(name); n != "" {
			out[n] = true
		}
	}
	return out
}

// suppressCLIFallback adds an adapter to the don't-auto-enroll list (called when
// the operator deletes a cli profile in the UI). Idempotent.
func (m *Manager) suppressCLIFallback(adapter string) {
	adapter = strings.TrimSpace(adapter)
	if m.pg == nil || adapter == "" {
		return
	}
	cur := m.cliFallbackSuppressed()
	if cur[adapter] {
		return
	}
	cur[adapter] = true
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	_ = m.pg.SetSetting(settingCLIFallbackSuppressed, strings.Join(names, ","))
}

// unsuppressCLIFallback removes an adapter from the don't-auto-enroll list
// (called when the operator manually re-enrolls it). Idempotent.
func (m *Manager) unsuppressCLIFallback(adapter string) {
	adapter = strings.TrimSpace(adapter)
	if m.pg == nil || adapter == "" {
		return
	}
	cur := m.cliFallbackSuppressed()
	if !cur[adapter] {
		return
	}
	delete(cur, adapter)
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	_ = m.pg.SetSetting(settingCLIFallbackSuppressed, strings.Join(names, ","))
}

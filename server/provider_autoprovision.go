package server

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"forge/agent"
	"forge/agent/cli"
	"forge/db"
)

// autoProvisionStatus is the additive discovery-report field that explains why
// the startup auto-provision pass is idle. Only booleans, a count, and a fixed
// reason leave the process -- never a credential or environment value.
type autoProvisionStatus struct {
	Skipped      bool   `json:"skipped"`
	Reason       string `json:"reason,omitempty"`
	ProfileCount int    `json:"profile_count"`
}

func autoProvisionInfo(disabled, hasEnvKey bool, profileCount int) autoProvisionStatus {
	st := autoProvisionStatus{ProfileCount: profileCount}
	switch {
	case disabled:
		st.Skipped, st.Reason = true, "disabled"
	case hasEnvKey:
		st.Skipped, st.Reason = true, "env_key"
	case profileCount > 0:
		st.Skipped, st.Reason = true, "profiles_exist"
	}
	return st
}

// AutoProvisionProviders makes a freshly booted server usable without manual
// setup: when no API key is configured and no usable LLM profile is active, it picks the
// first CLI that passes the non-interactive readiness probe and activates a
// kind=cli profile. Set FORGE_AUTO_PROVISION=0 to disable.
func (s *Server) AutoProvisionProviders() {
	if strings.TrimSpace(os.Getenv("FORGE_AUTO_PROVISION")) == "0" {
		return
	}
	if _, ok := agent.FromEnv(); ok {
		return
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	pg := s.m.PG()
	active, err := pg.ActiveProfile()
	if err == nil && active != nil {
		if active.Kind == "cli" {
			if active.CredentialVerificationState == "ready" || active.AllowUnverifiedDispatch {
				return
			}
		} else if strings.TrimSpace(active.APIKey) != "" {
			return
		}
	}
	profiles, _ := pg.ListProfiles()
	for _, p := range profiles {
		if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) {
			if err := pg.SetActiveProfile(p.ID); err == nil {
				s.invalidateProfileAgents()
				s.reapplyActiveProfile()
				go s.reconcileConcurrency()
				log.Printf("[llm] auto-provision activated existing ready CLI profile %s (%d)", p.Name, p.ID)
				return
			}
		}
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	manifest, _ := cli.LoadCredentialManifest("")
	discovered := cli.Discover(ctx, true)
	byAdapter := make(map[string]cli.Discovery, len(discovered))
	for _, d := range discovered {
		byAdapter[d.Name] = d
	}
	preferred := []string{cli.AdapterCodex, "claude", "opencode", "agy", "copilot", "kiro-cli"}
	var target *cli.Discovery
	for _, name := range preferred {
		if d, ok := byAdapter[name]; ok && d.Supported && d.Configured && d.Present && (d.Ready || d.Verified) {
			target = &d
			break
		}
	}
	if target == nil {
		for _, d := range discovered {
			if d.Supported && d.Configured && d.Present && (d.Ready || d.Verified) {
				target = &d
				break
			}
		}
	}
	if target == nil {
		return
	}
	d := *target
	res, usable := cli.CheckUsable(cli.Options{Adapter: d.Name, ExePath: d.Path})
	if !usable {
		return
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
	id, err := pg.SaveProfile(&db.LLMProfile{
		Name:                        "auto-cli-" + d.Name,
		Kind:                        "cli",
		CLIAdapter:                  d.Name,
		CLIExePath:                  res.Path,
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         sourceRef,
		CredentialAccountHint:       d.AccountHint,
		CredentialVerificationState: "unverified",
	})
	if err != nil {
		return
	}
	log.Printf("[llm] auto-enrolled discovered CLI provider %s (profile id %d, source %s, unverified)", d.Name, id, sourceRef)
}

// AutoVerifyBootCLI verifies every enrolled CLI profile at boot. Ready profiles
// are retained; each other profile gets one bounded verification attempt, and a
// ready Codex profile is selected as the dispatcher. HTTP API-key profiles are
// never auto-verified.
func (s *Server) AutoVerifyBootCLI(ctx context.Context) {
	if strings.TrimSpace(os.Getenv("FORGE_AUTO_PROVISION")) == "0" {
		return
	}
	if _, ok := agent.FromEnv(); ok {
		return
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	s.bootAutoVerifyOnce.Do(func() {
		s.autoVerifyBootCLIOnce(ctx)
	})
}

func (s *Server) autoVerifyBootCLIOnce(ctx context.Context) {
	pg := s.m.PG()
	if pg == nil {
		return
	}

	profiles, err := pg.ListProfiles()
	if err != nil || len(profiles) == 0 {
		return
	}

	// Verify ALL enrolled CLI profiles at boot.
	for _, p := range profiles {
		if p.Kind != "cli" {
			continue
		}
		if p.CredentialVerificationState == "ready" {
			maskedHint := cli.MaskAccountHint(p.CredentialAccountHint)
			if maskedHint == "" {
				maskedHint = "none"
			}
			log.Printf("[llm] boot auto-verify CLI profile %s (%d, adapter %s): ready/verified (hint=%s)",
				p.Name, p.ID, p.CLIAdapter, maskedHint)
			continue
		}

		verifyErr := s.VerifyProfile(ctx, p.ID)
		if verifyErr == nil {
			maskedHint := cli.MaskAccountHint(p.CredentialAccountHint)
			if maskedHint == "" {
				maskedHint = "none"
			}
			log.Printf("[llm] boot auto-verify CLI profile %s (%d, adapter %s): ready/verified (result=success, hint=%s, timestamp=%s)",
				p.Name, p.ID, p.CLIAdapter, maskedHint, time.Now().UTC().Format(time.RFC3339))
		} else {
			_, class := verificationFailureMetadata(verifyErr.Error())
			if class == "" {
				class = "unknown"
			}
			maskedHint := cli.MaskAccountHint(p.CredentialAccountHint)
			if maskedHint == "" {
				maskedHint = "none"
			}
			log.Printf("[llm] boot auto-verify CLI profile %s (%d, adapter %s): verification failed: class=%s hint=%s timestamp=%s",
				p.Name, p.ID, p.CLIAdapter, class, maskedHint, time.Now().UTC().Format(time.RFC3339))
		}
	}

	// Ensure active profile is configured. Codex remains the default dispatcher.
	active, err := pg.ActiveProfile()
	if err == nil && active != nil {
		if active.Kind == "cli" {
			if active.CredentialVerificationState == "ready" || active.AllowUnverifiedDispatch {
				s.invalidateProfileAgents()
				s.reapplyActiveProfile()
				go s.reconcileConcurrency()
				return
			}
		} else if strings.TrimSpace(active.APIKey) != "" {
			s.invalidateProfileAgents()
			s.reapplyActiveProfile()
			go s.reconcileConcurrency()
			return
		}
	}

	// Re-fetch profiles to reflect updated verification states.
	profiles, _ = pg.ListProfiles()

	// Select best ready candidate: codex first if enrolled and ready, else first ready CLI profile.
	var candidate *db.LLMProfile
	for _, p := range profiles {
		if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) && p.CLIAdapter == cli.AdapterCodex {
			candidate = p
			break
		}
	}
	if candidate == nil {
		for _, p := range profiles {
			if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) {
				candidate = p
				break
			}
		}
	}

	if candidate != nil {
		if err := pg.SetActiveProfile(candidate.ID); err != nil {
			log.Printf("[llm] boot auto-verify failed to set active profile %s (%d): %v", candidate.Name, candidate.ID, err)
			return
		}
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
		go s.reconcileConcurrency()
		maskedHint := cli.MaskAccountHint(candidate.CredentialAccountHint)
		if maskedHint == "" {
			maskedHint = "none"
		}
		log.Printf("[llm] boot auto-verified and activated CLI profile %s (%d, adapter %s, result=success, hint=%s, timestamp=%s) - engine active",
			candidate.Name, candidate.ID, candidate.CLIAdapter, maskedHint, time.Now().UTC().Format(time.RFC3339))
		return
	}

	// Fail closed: no ready candidate found.
	log.Printf("[llm] boot auto-verify failed: no ready CLI profiles - engine idle")
}

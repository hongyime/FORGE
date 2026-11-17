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
// reason leave the process — never a credential or environment value.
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

// AutoVerifyBootCLI verifies enrolled CLI profiles at boot to activate the engine
// with zero human intervention. It verifies the best candidate (codex first if
// enrolled, else the first enrolled CLI profile). If verification succeeds, it sets
// the profile active so the engine leaves IDLE. If verification fails, it logs why
// (failure class only, masked hint, timestamp) and leaves the engine idle.
// Exactly ONE attempt at boot, fail-closed, no retry loop. CLI only (HTTP API-key
// profiles are never auto-verified).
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

	// If an active profile is already configured and ready/valid, nothing to do.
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

	profiles, err := pg.ListProfiles()
	if err != nil || len(profiles) == 0 {
		return
	}

	// If an enrolled CLI profile is already verified as ready, activate it directly.
	var readyCandidate *db.LLMProfile
	for _, p := range profiles {
		if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) && p.CLIAdapter == cli.AdapterCodex {
			readyCandidate = p
			break
		}
	}
	if readyCandidate == nil {
		for _, p := range profiles {
			if p.Kind == "cli" && (p.CredentialVerificationState == "ready" || p.AllowUnverifiedDispatch) {
				readyCandidate = p
				break
			}
		}
	}
	if readyCandidate != nil {
		if err := pg.SetActiveProfile(readyCandidate.ID); err == nil {
			s.invalidateProfileAgents()
			s.reapplyActiveProfile()
			go s.reconcileConcurrency()
			log.Printf("[llm] boot auto-verify activated existing ready CLI profile %s (%d)", readyCandidate.Name, readyCandidate.ID)
			return
		}
	}

	// Select best/default unverified candidate: codex first if enrolled, else first enrolled CLI profile.
	var candidate *db.LLMProfile
	for _, p := range profiles {
		if p.Kind == "cli" && p.CLIAdapter == cli.AdapterCodex {
			candidate = p
			break
		}
	}
	if candidate == nil {
		for _, p := range profiles {
			if p.Kind == "cli" {
				candidate = p
				break
			}
		}
	}
	if candidate == nil {
		return
	}

	// Exactly ONE verification attempt at boot via VerifyProfile (bounded probe, audited CLIAttempt).
	verifyErr := s.VerifyProfile(ctx, candidate.ID)
	if verifyErr == nil {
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

	// Fail closed: log why (failure class only, masked hint, timestamp) and leave engine idle.
	// Never log secrets, error messages containing raw output, or raw tokens.
	_, class := verificationFailureMetadata(verifyErr.Error())
	if class == "" {
		class = "unknown"
	}
	maskedHint := cli.MaskAccountHint(candidate.CredentialAccountHint)
	if maskedHint == "" {
		maskedHint = "none"
	}
	log.Printf("[llm] boot auto-verify failed: class=%s hint=%s timestamp=%s - engine idle",
		class, maskedHint, time.Now().UTC().Format(time.RFC3339))
}

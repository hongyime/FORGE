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

// autoProvisionStatus remains the intentionally non-secret discovery summary.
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
	}
	return st
}

var preferredHostCLIAdapters = []string{cli.AdapterCodex, "claude", "opencode", "agy", "copilot", "kiro-cli"}

// AutoProvisionProviders is kept as the startup entry point. It now performs
// only native status checks; it never spends a model turn.
func (s *Server) AutoProvisionProviders() { s.SyncHostCLIProfiles(s.ctx) }

// AutoVerifyBootCLI is retained for compatibility with callers from older
// deployments. Verification is now an explicit diagnostic action only.
func (s *Server) AutoVerifyBootCLI(context.Context) {}

// SyncHostCLIProfiles reconciles installed, signed-in CLIs with persisted
// profiles and selects the deterministic preferred ready CLI in automatic mode.
func (s *Server) SyncHostCLIProfiles(parent context.Context) {
	if s == nil || s.m == nil || s.m.PG() == nil || strings.TrimSpace(os.Getenv("FORGE_AUTO_PROVISION")) == "0" {
		return
	}
	if _, ok := agent.FromEnv(); ok {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	s.syncHostCLIProfiles(cli.Discover(ctx, true))
}

func (s *Server) syncHostCLIProfiles(rows []cli.Discovery) {
	pg := s.m.PG()
	profiles, err := pg.ListProfiles()
	if err != nil {
		return
	}
	byAdapter := make(map[string]*db.LLMProfile)
	for _, p := range profiles {
		if p.Kind == "cli" && byAdapter[p.CLIAdapter] == nil {
			byAdapter[p.CLIAdapter] = p
		}
	}
	changed := false
	for _, row := range rows {
		if !row.KnownAdapter || !row.Supported || !row.Present {
			continue
		}
		p := byAdapter[row.Name]
		if row.Ready {
			sourceRef := row.CredentialSourceRef
			if sourceRef == "" && cli.NativeHostMode() {
				sourceRef = cli.NativeCredentialSourceRef
			}
			if sourceRef == "" {
				continue
			}
			if p == nil {
				id, saveErr := pg.SaveProfile(&db.LLMProfile{Name: "cli-" + row.Name, Kind: "cli", CLIAdapter: row.Name, CLIExePath: row.Path, Model: "default", Streaming: true, CredentialSourceRef: sourceRef, CredentialAccountHint: row.AccountHint, CredentialVerificationState: "ready"})
				if saveErr != nil {
					continue
				}
				p = &db.LLMProfile{ID: id, CLIAdapter: row.Name}
				byAdapter[row.Name], changed = p, true
				log.Printf("[llm] auto-enrolled ready CLI %s", row.Name)
			} else if err := pg.ReconcileCLIProfile(p.ID, row.Path, sourceRef, row.AccountHint, "ready", ""); err == nil {
				changed = true
			}
			continue
		}
		if row.SignedOut && p != nil {
			if err := pg.ReconcileCLIProfile(p.ID, p.CLIExePath, p.CredentialSourceRef, p.CredentialAccountHint, "failed", "auth"); err == nil {
				changed = true
			}
		}
	}

	if s.m.HostCLISelection() == "automatic" {
		if fresh, err := pg.ListProfiles(); err == nil {
			if candidate := preferredReadyCLI(fresh); candidate != nil {
				active, _ := pg.ActiveProfile()
				if active == nil || active.ID != candidate.ID {
					if err := pg.SetActiveProfile(candidate.ID); err == nil {
						changed = true
					}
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

func preferredReadyCLI(profiles []*db.LLMProfile) *db.LLMProfile {
	byAdapter := make(map[string]*db.LLMProfile)
	for _, p := range profiles {
		if p.Kind == "cli" && p.CredentialVerificationState == "ready" && byAdapter[p.CLIAdapter] == nil {
			byAdapter[p.CLIAdapter] = p
		}
	}
	for _, adapter := range preferredHostCLIAdapters {
		if p := byAdapter[adapter]; p != nil {
			return p
		}
	}
	for _, p := range profiles {
		if p.Kind == "cli" && p.CredentialVerificationState == "ready" {
			return p
		}
	}
	return nil
}

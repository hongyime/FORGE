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
// setup: when no API key is configured and no LLM profile exists, it picks the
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
	if profiles, err := pg.ListProfiles(); err == nil && len(profiles) > 0 {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	for _, d := range cli.Discover(ctx, false) {
		if !d.Supported || !d.Configured || !d.Present {
			continue
		}
		res, usable := cli.CheckUsable(cli.Options{Adapter: d.Name, ExePath: d.Path})
		if !usable {
			continue
		}
		id, err := pg.SaveProfile(&db.LLMProfile{
			Name:       "auto-cli-" + d.Name,
			Kind:       "cli",
			CLIAdapter: d.Name,
			CLIExePath: res.Path,
			Model:      "default",
			Streaming:  true,
		})
		if err != nil {
			continue
		}
		if err := pg.SetActiveProfile(id); err != nil {
			continue
		}
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
		log.Printf("[llm] auto-provisioned CLI provider %s", d.Name)
		return
	}
}

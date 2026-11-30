package server

import (
	"fmt"
	"strings"
)

// EnrollReadyCLIFallbacks is retained for integrations that used the old name.
// Selection and enrolment now share the one no-model-turn synchronization path.
func (s *Server) EnrollReadyCLIFallbacks() { s.SyncHostCLIProfiles(s.ctx) }

// CLIAutoFallbackEnabled reports whether legacy CLI auto-enrolment is enabled.
func (m *Manager) CLIAutoFallbackEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingCLIAutoFallback, true)
}

// HostCLISelection defaults to automatic. Any other persisted value is treated
// as automatic so an old or corrupt setting cannot pin a provider indefinitely.
func (m *Manager) HostCLISelection() string {
	if m == nil || m.pg == nil {
		return "automatic"
	}
	v, ok, err := m.pg.GetSetting(settingHostCLISelection)
	if err == nil && ok && v == "manual" {
		return "manual"
	}
	return "automatic"
}

func (m *Manager) SetHostCLISelection(mode string) error {
	if mode != "automatic" && mode != "manual" {
		return fmt.Errorf("invalid host CLI selection mode")
	}
	return m.pg.SetSetting(settingHostCLISelection, mode)
}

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

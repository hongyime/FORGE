package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Provider quota breaker: repeated 429 / Retry-After / exhausted-quota outcomes
// pause campaign admission for that provider. State lives in scheduler_state so
// a restart keeps the pause, and provider keys are hashed in both the key and
// any log line.
const (
	rateLimitThresholdEnv = "FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD"
	rateLimitWindowEnv    = "FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS"
	providerCooldownEnv   = "FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS"

	rateLimitThresholdDefault = 3
	rateLimitWindowDefault    = 600 * time.Second
	providerCooldownDefault   = 900 * time.Second
	providerBreakerKeyPrefix  = "campaign:breaker:"
)

type providerBreakerState struct {
	Events      []int64 `json:"events"`
	PausedUntil int64   `json:"paused_until,omitempty"`
	RetryAfter  int64   `json:"retry_after,omitempty"`
}

func rateLimitThreshold() int { return campaignCfg().RateLimitThreshold }

func rateLimitWindow() time.Duration {
	seconds := campaignCfg().RateLimitWindowSeconds
	if seconds <= 0 {
		return rateLimitWindowDefault
	}
	return time.Duration(seconds) * time.Second
}

func providerCooldown() time.Duration {
	seconds := campaignCfg().ProviderCooldownSeconds
	if seconds <= 0 {
		return providerCooldownDefault
	}
	return time.Duration(seconds) * time.Second
}

func providerBreakerKey(provider string) string {
	return providerBreakerKeyPrefix + discoveryMetricKey(strings.ToLower(strings.TrimSpace(provider)))
}

func (m *Manager) loadProviderBreaker(provider string) providerBreakerState {
	var state providerBreakerState
	if m == nil || m.pg == nil {
		return state
	}
	raw, err := m.pg.GetSchedState(providerBreakerKey(provider))
	if err != nil || strings.TrimSpace(raw) == "" {
		return state
	}
	_ = json.Unmarshal([]byte(raw), &state)
	return state
}

func (m *Manager) saveProviderBreaker(provider string, state providerBreakerState) error {
	if m == nil || m.pg == nil {
		return nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return m.pg.SetSchedState(providerBreakerKey(provider), string(raw))
}

func (s providerBreakerState) pruned(now time.Time) providerBreakerState {
	cutoff := now.Add(-rateLimitWindow()).Unix()
	kept := s.Events[:0]
	for _, ts := range s.Events {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	s.Events = kept
	return s
}

// observeProviderRateLimit records one quota event; the threshold event pauses
// the provider for the cooldown, extended by any Retry-After.
func (m *Manager) observeProviderRateLimit(provider string, now time.Time, retryAfter time.Duration) error {
	if m == nil || m.pg == nil {
		return nil
	}
	state := m.loadProviderBreaker(provider).pruned(now)
	state.Events = append(state.Events, now.Unix())
	if retryAfter > 0 {
		state.RetryAfter = int64(retryAfter / time.Second)
	}
	if len(state.Events) >= rateLimitThreshold() {
		pause := now.Add(providerCooldown())
		if retryAfter > 0 {
			if extended := now.Add(retryAfter); extended.After(pause) {
				pause = extended
			}
		}
		if pause.Unix() > state.PausedUntil {
			state.PausedUntil = pause.Unix()
		}
	}
	return m.saveProviderBreaker(provider, state)
}

// campaignProviderPaused reports whether the provider is inside a cooldown.
func (m *Manager) campaignProviderPaused(provider string, now time.Time) bool {
	state := m.loadProviderBreaker(provider)
	if state.PausedUntil <= 0 {
		return false
	}
	return now.Unix() < state.PausedUntil
}

// providerPauseRemaining returns the remaining cooldown for a provider.
func (m *Manager) providerPauseRemaining(provider string, now time.Time) time.Duration {
	state := m.loadProviderBreaker(provider)
	if state.PausedUntil <= 0 {
		return 0
	}
	remaining := time.Unix(state.PausedUntil, 0).Sub(now)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// maxCampaignProviderPauseRemaining returns the maximum remaining cooldown across
// all paused providers in scheduler_state.
func (m *Manager) maxCampaignProviderPauseRemaining(now time.Time) time.Duration {
	if m == nil || m.pg == nil {
		return 0
	}
	rows, err := m.pg.Query(`SELECT value FROM scheduler_state WHERE key LIKE $1`, providerBreakerKeyPrefix+"%")
	if err != nil {
		return 0
	}
	defer rows.Close()

	var maxRemaining time.Duration
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var state providerBreakerState
		if err := json.Unmarshal([]byte(raw), &state); err != nil {
			continue
		}
		if state.PausedUntil > 0 {
			remaining := time.Unix(state.PausedUntil, 0).Sub(now)
			if remaining > maxRemaining {
				maxRemaining = remaining
			}
		}
	}
	return maxRemaining
}

// campaignAdmitProviderTarget defers admission while the provider is paused.
func (m *Manager) campaignAdmitProviderTarget(target string, workers int, provider string, now time.Time) (bool, string) {
	if m.campaignProviderPaused(provider, now) {
		return false, "provider_paused"
	}
	return m.campaignAdmitTarget(target, workers)
}

// noteProviderRateLimit is the recipe-step observation hook: it recognises the
// common quota signals and feeds the breaker with a hashed provider identity.
func (s *Server) noteProviderRateLimit(provider, output, errText string) {
	if s == nil || s.m == nil {
		return
	}
	text := strings.ToLower(output + "\n" + errText)
	var retryAfter time.Duration
	for _, token := range []string{"retry-after", "retry after"} {
		if idx := strings.Index(text, token); idx >= 0 {
			rest := text[idx+len(token):]
			fields := strings.FieldsFunc(rest, func(r rune) bool { return r < '0' || r > '9' })
			if len(fields) > 0 {
				if secs, err := strconv.Atoi(fields[0]); err == nil && secs > 0 {
					retryAfter = time.Duration(secs) * time.Second
				}
			}
			break
		}
	}
	quota := strings.Contains(text, "429") || strings.Contains(text, "quota exhausted") ||
		strings.Contains(text, "rate limit") || retryAfter > 0
	if !quota {
		return
	}
	_ = s.m.observeProviderRateLimit(provider, time.Now(), retryAfter)
}

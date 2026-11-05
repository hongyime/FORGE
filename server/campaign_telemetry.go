package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

const campaignTelemetryAction = "campaign_telemetry"

// campaignStartRecord is the per-task start telemetry payload.
type campaignStartRecord struct {
	Target           string
	QueueTimeMS      int64
	ActiveTargets    int
	LeasedSlots      int
	RequestedCap     int
	EffectiveCap     int
	DelayMS          int64
	ProviderPressure string
	ExitStatus       string
}

// recordCampaignStartTelemetry writes the start row with a hashed target key.
func (m *Manager) recordCampaignStartTelemetry(taskID int64, rec campaignStartRecord) error {
	if m == nil || m.pg == nil || taskID <= 0 {
		return nil
	}
	details, err := json.Marshal(map[string]any{
		"day":               time.Now().UTC().Format("2006-01-02"),
		"target_key":        discoveryMetricKey(strings.ToLower(strings.TrimSpace(rec.Target))),
		"queue_time_ms":     rec.QueueTimeMS,
		"active_targets":    rec.ActiveTargets,
		"leased_slots":      rec.LeasedSlots,
		"requested_cap":     rec.RequestedCap,
		"effective_cap":     rec.EffectiveCap,
		"delay_ms":          rec.DelayMS,
		"provider_pressure": rec.ProviderPressure,
		"exit_status":       rec.ExitStatus,
	})
	if err != nil {
		return err
	}
	return m.pg.AppendEventDetails(taskID, campaignTelemetryAction, details)
}

// campaignTelemetryScoreboard is the read model returned by the endpoint.
type campaignTelemetryScoreboard struct {
	ActiveTargets    int                `json:"active_targets"`
	LeasedSlots      int                `json:"leased_slots"`
	RequestedCap     int                `json:"requested_cap"`
	EffectiveCap     int                `json:"effective_cap"`
	CompletedPerHour int                `json:"completed_per_hour"`
	QueueTimeMS      campaignQueueTimes `json:"queue_time_ms"`
	Breakers         []campaignBreaker  `json:"breakers"`
	// DiscoveryConversion is the 7-day feed-to-engagement conversion (additive).
	DiscoveryConversion DiscoveryMetrics `json:"discovery_conversion"`
	// CurrentPersona is the identity FORGE last presented (L4-1). Nil until a
	// task has run; carries no secrets (public UA + a TLS-target label).
	CurrentPersona *personaTelemetry `json:"current_persona,omitempty"`
}

type campaignQueueTimes struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
}

type campaignBreaker struct {
	ProviderHash string `json:"provider_hash"`
	PausedUntil  int64  `json:"paused_until"`
}

func (m *Manager) campaignTelemetryScoreboard() campaignTelemetryScoreboard {
	active, slots, limit, budget := m.campaignSchedulerSnapshot()
	board := campaignTelemetryScoreboard{
		ActiveTargets: active, LeasedSlots: slots,
		RequestedCap: limit, EffectiveCap: budget,
	}
	if m == nil || m.pg == nil {
		return board
	}
	if metrics, err := m.discoveryConversionMetrics(discoveryMetricsDays); err == nil {
		board.DiscoveryConversion = metrics
	}
	board.CurrentPersona = m.currentPersonaTelemetry()
	_ = m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL
AND status='done' AND completed_at >= now() - interval '1 hour'`).Scan(&board.CompletedPerHour)

	rows, err := m.pg.Query(`SELECT details_json::text FROM autopilot_events
WHERE action=$1 ORDER BY id DESC LIMIT 200`, campaignTelemetryAction)
	if err == nil {
		var queue []float64
		for rows.Next() {
			var raw string
			if rows.Scan(&raw) != nil {
				continue
			}
			var payload struct {
				QueueTimeMS float64 `json:"queue_time_ms"`
			}
			if json.Unmarshal([]byte(raw), &payload) == nil {
				queue = append(queue, payload.QueueTimeMS)
			}
		}
		_ = rows.Err()
		rows.Close()
		sort.Float64s(queue)
		board.QueueTimeMS = campaignQueueTimes{P50: percentile(queue, 0.50), P95: percentile(queue, 0.95)}
	}

	now := time.Now().Unix()
	breakerRows, err := m.pg.Query(`SELECT key, value FROM scheduler_state WHERE key LIKE $1`, providerBreakerKeyPrefix+"%")
	if err == nil {
		for breakerRows.Next() {
			var key, value string
			if breakerRows.Scan(&key, &value) != nil {
				continue
			}
			var state providerBreakerState
			if json.Unmarshal([]byte(value), &state) != nil || state.PausedUntil <= now {
				continue
			}
			board.Breakers = append(board.Breakers, campaignBreaker{
				ProviderHash: strings.TrimPrefix(key, providerBreakerKeyPrefix),
				PausedUntil:  state.PausedUntil,
			})
		}
		_ = breakerRows.Err()
		breakerRows.Close()
	}
	return board
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	idx := int(float64(len(values)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx]
}

// campaignTelemetryEndpoint returns the campaign scoreboard. It exposes only
// counters and hashed provider keys, never targets, IPs, or secrets.
func (s *Server) campaignTelemetryEndpoint(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.m.campaignTelemetryScoreboard())
}

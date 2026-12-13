package server

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"forge/internal/vpn"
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
	GeneratedAt         time.Time          `json:"generated_at"`
	ActiveTargets       int                `json:"active_targets"`
	LeasedSlots         int                `json:"leased_slots"`
	PendingReservations int                `json:"pending_reservations"`
	StaleUnownedLeases  int                `json:"stale_unowned_leases"`
	RequestedCap        int                `json:"requested_cap"`
	EffectiveCap        int                `json:"effective_cap"`
	CompletedPerHour    int                `json:"completed_per_hour"`
	QueueTimeMS         campaignQueueTimes `json:"queue_time_ms"`
	Breakers            []campaignBreaker  `json:"breakers"`
	// DiscoveryConversion is the 7-day feed-to-engagement conversion (additive).
	DiscoveryConversion DiscoveryMetrics `json:"discovery_conversion"`
	// CurrentPersona is the identity FORGE last presented (L4-1). Nil until a
	// task has run; carries no secrets (public UA + a TLS-target label).
	CurrentPersona *personaTelemetry `json:"current_persona,omitempty"`
	// VPN and feed-intake freshness (T-04): stable classes and timestamps
	// only, filled by the endpoint. Never on public /api/health.
	VPNState                   string     `json:"vpn_state"`
	VPNCheckedAt               *time.Time `json:"vpn_checked_at,omitempty"`
	LastSuccessfulFeedIntakeAt *time.Time `json:"last_successful_feed_intake_at"`
	ConsecutiveIntakeFailures  int        `json:"consecutive_intake_failures"`
	LastIntakeFailureClass     string     `json:"last_intake_failure_class"`
}

type campaignQueueTimes struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
}

type campaignBreaker struct {
	ProviderHash string `json:"provider_hash"`
	PausedUntil  int64  `json:"paused_until"`
}

func (m *Manager) campaignTelemetryScoreboard() (campaignTelemetryScoreboard, error) {
	active, slots, limit, budget := m.campaignSchedulerSnapshot()
	board := campaignTelemetryScoreboard{
		GeneratedAt:   time.Now().UTC(),
		ActiveTargets: active, LeasedSlots: slots,
		RequestedCap: limit, EffectiveCap: budget,
		PendingReservations: m.campaignPendingReservations(),
	}
	if m == nil || m.pg == nil {
		return board, fmt.Errorf("database unavailable")
	}
	metrics, err := m.discoveryConversionMetrics(discoveryMetricsDays)
	if err != nil {
		return board, err
	}
	board.DiscoveryConversion = metrics
	persona, err := m.currentPersonaTelemetry()
	if err != nil {
		return board, err
	}
	board.CurrentPersona = persona
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL
AND status='done' AND completed_at >= now() - interval '1 hour'`).Scan(&board.CompletedPerHour); err != nil {
		return board, err
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM target_leases WHERE state='claimed' AND task_id IS NULL AND updated_at < now()-interval '24 hours'`).Scan(&board.StaleUnownedLeases); err != nil {
		return board, err
	}

	rows, err := m.pg.Query(`SELECT details_json::text FROM autopilot_events
WHERE action=$1 ORDER BY id DESC LIMIT 200`, campaignTelemetryAction)
	if err != nil {
		return board, err
	}
	defer rows.Close()
	var queue []float64
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return board, err
		}
		var payload struct {
			QueueTimeMS float64 `json:"queue_time_ms"`
		}
		if json.Unmarshal([]byte(raw), &payload) == nil {
			queue = append(queue, payload.QueueTimeMS)
		}
	}
	if err := rows.Err(); err != nil {
		return board, err
	}
	sort.Float64s(queue)
	board.QueueTimeMS = campaignQueueTimes{P50: percentile(queue, 0.50), P95: percentile(queue, 0.95)}

	now := time.Now().Unix()
	breakerRows, err := m.pg.Query(`SELECT key, value FROM scheduler_state WHERE key LIKE $1`, providerBreakerKeyPrefix+"%")
	if err != nil {
		return board, err
	}
	defer breakerRows.Close()
	for breakerRows.Next() {
		var key, value string
		if err := breakerRows.Scan(&key, &value); err != nil {
			return board, err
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
	if err := breakerRows.Err(); err != nil {
		return board, err
	}
	return board, nil
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	idx := int(math.Ceil(float64(len(values))*p)) - 1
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
	board, err := s.m.campaignTelemetryScoreboard()
	if err == nil {
		s.fillPipelineTelemetry(&board)
		s.telemetryCache.Store(board)
		writeJSON(w, http.StatusOK, board)
		return
	}
	response := map[string]any{"error": "telemetry unavailable", "stale": true}
	if cached, ok := s.telemetryCache.Load(); ok {
		response["last_known_at"] = cached.GeneratedAt
		response["telemetry"] = cached
	}
	writeJSON(w, http.StatusServiceUnavailable, response)
}

const vpnTelemetryTTL = 30 * time.Second

// classifyVPNProbe maps a probe result to a stable telemetry state. Raw probe
// output never leaves this function.
func classifyVPNProbe(err error) string {
	if err == nil {
		return "connected"
	}
	if strings.HasPrefix(err.Error(), "VPN is not connected") {
		return "disconnected"
	}
	return "probe_failed"
}

func (s *Server) probeVPNState(now time.Time) (string, time.Time) {
	s.vpnTelemetryMu.Lock()
	defer s.vpnTelemetryMu.Unlock()
	if s.vpnTelemetryState != "" && now.Sub(s.vpnTelemetryCheckedAt) < vpnTelemetryTTL {
		return s.vpnTelemetryState, s.vpnTelemetryCheckedAt
	}
	fn := s.vpnStatusFn
	if fn == nil {
		fn = vpn.Status
	}
	_, err := fn()
	s.vpnTelemetryState = classifyVPNProbe(err)
	s.vpnTelemetryCheckedAt = now
	return s.vpnTelemetryState, now
}

func (s *Server) fillPipelineTelemetry(board *campaignTelemetryScoreboard) {
	now := s.feedClockNow()
	state, checkedAt := s.probeVPNState(now)
	board.VPNState = state
	board.VPNCheckedAt = &checkedAt
	consecutive, class, lastSuccess, hasSuccess := s.feedIntakeState()
	board.ConsecutiveIntakeFailures = consecutive
	board.LastIntakeFailureClass = class
	if hasSuccess {
		board.LastSuccessfulFeedIntakeAt = &lastSuccess
	}
}

type telemetryCache struct {
	mu    sync.RWMutex
	board campaignTelemetryScoreboard
	ok    bool
}

func (c *telemetryCache) Store(board campaignTelemetryScoreboard) {
	c.mu.Lock()
	c.board, c.ok = board, true
	c.mu.Unlock()
}

func (c *telemetryCache) Load() (campaignTelemetryScoreboard, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.board, c.ok
}

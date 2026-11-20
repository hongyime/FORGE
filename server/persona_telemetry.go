package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

// personaTelemetryAction is the autopilot_events action for the per-task
// persona/fingerprint ledger. One row per task records which identity FORGE
// wore, so an evasion run is reproducible and auditable (L4-1).
const personaTelemetryAction = "persona_fingerprint"

// personaTelemetry is the read model for the current/last persona surface. It
// carries no secrets: the UA is a public browser string, and the TLS target is
// a label, not a key.
type personaTelemetry struct {
	PersonaIndex   int    `json:"persona_index"`
	TLSTarget      string `json:"tls_target"`
	AcceptLanguage string `json:"accept_language"`
	UserAgent      string `json:"user_agent"`
	// UAFingerprint is a short stable hash of the UA, the same shape as the
	// JA3/JA4 fingerprint the TLS layer will add once impersonation lands (L2).
	// Until then it is the honest, available fingerprint of the identity.
	UAFingerprint string `json:"ua_fingerprint"`
	// JA3 is the TLS ClientHello fingerprint. Empty until L2 impersonation lands;
	// recording it empty (rather than faking a hash) keeps the ledger honest.
	JA3 string `json:"ja3,omitempty"`
	At  int64  `json:"at"`
}

// recordPersonaTelemetry appends one persona row to autopilot_events so the run
// has a reproducible fingerprint ledger. Best-effort: a telemetry write never
// blocks a task.
func (m *Manager) recordPersonaTelemetry(taskID int64, idx int, p *HTTPProfile) {
	if m == nil || m.pg == nil || taskID <= 0 || p == nil {
		return
	}
	details, err := json.Marshal(personaTelemetryRecord(idx, p))
	if err != nil {
		return
	}
	_ = m.pg.AppendEventDetails(taskID, personaTelemetryAction, details)
}

// personaTelemetryRecord builds the ledger row for a persona. Split out so it is
// unit-testable without a database.
func personaTelemetryRecord(idx int, p *HTTPProfile) personaTelemetry {
	return personaTelemetry{
		PersonaIndex:   idx,
		TLSTarget:      string(p.TLSTarget),
		AcceptLanguage: p.AcceptLanguage,
		UserAgent:      p.UserAgent,
		UAFingerprint:  uaFingerprint(p.UserAgent),
		At:             time.Now().Unix(),
	}
}

// uaFingerprint is a short stable hash of the User-Agent, matching the key shape
// used elsewhere in telemetry (discoveryMetricKey).
func uaFingerprint(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:])[:16]
}

// currentPersonaTelemetry reads the most recent persona row, or nil when none.
func (m *Manager) currentPersonaTelemetry() (*personaTelemetry, error) {
	if m == nil || m.pg == nil {
		return nil, nil
	}
	var raw string
	err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE action=$1 ORDER BY id DESC LIMIT 1`, personaTelemetryAction).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	var pt personaTelemetry
	if json.Unmarshal([]byte(raw), &pt) != nil {
		return nil, nil
	}
	return &pt, nil
}

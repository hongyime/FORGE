package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// Tripwire asset states. State only moves forward:
// normal -> tripwire_suspect -> excluded.
const (
	AssetStateNormal          = "normal"
	AssetStateTripwireSuspect = "tripwire_suspect"
	AssetStateExcluded        = "excluded"

	// TripwireFindingVulnClass marks the single observation finding a halted
	// asset gets. It is an observation, not a confirmed vulnerability.
	TripwireFindingVulnClass = "tripwire_suspect"
)

// TripwireConfig parameterises tripwire escalation. The feature is always on;
// only the threshold is configurable. Default 2 means the first suspect fact
// halts the asset (tripwire_suspect) and the second excludes it terminally.
type TripwireConfig struct {
	SuspectThreshold int
}

// DefaultTripwireConfig is the zero-config threshold.
func DefaultTripwireConfig() TripwireConfig {
	return TripwireConfig{SuspectThreshold: 2}
}

func (c TripwireConfig) normalized() TripwireConfig {
	if c.SuspectThreshold <= 0 {
		c.SuspectThreshold = DefaultTripwireConfig().SuspectThreshold
	}
	return c
}

func tripwireRank(state string) int {
	switch state {
	case AssetStateTripwireSuspect:
		return 1
	case AssetStateExcluded:
		return 2
	default:
		return 0
	}
}

func normalizeTripwireState(state string) string {
	switch state {
	case AssetStateTripwireSuspect, AssetStateExcluded:
		return state
	default:
		return AssetStateNormal
	}
}

// nextTripwireState advances the state monotonically. It never regresses: a
// lower candidate cannot roll back an already halted or excluded asset.
func nextTripwireState(current string, hits int, cfg TripwireConfig) string {
	cfg = cfg.normalized()
	current = normalizeTripwireState(current)
	next := AssetStateNormal
	switch {
	case hits >= cfg.SuspectThreshold:
		next = AssetStateExcluded
	case hits > 0:
		next = AssetStateTripwireSuspect
	}
	if tripwireRank(next) < tripwireRank(current) {
		return current
	}
	return next
}

// AssetAllowsAutonomousAction reports whether an asset may be touched by an
// autonomous technique. Both halted states return false.
func AssetAllowsAutonomousAction(state string) bool {
	return normalizeTripwireState(state) == AssetStateNormal
}

// TripwireSuspectRequest records one suspect observation against an asset.
type TripwireSuspectRequest struct {
	TaskID  int64
	AssetID int64
	NodeID  int64
	Reason  string
	Config  TripwireConfig
}

// TripwireResult reports the asset's new state and the observation finding.
type TripwireResult struct {
	AssetID   int64  `json:"asset_id"`
	State     string `json:"state"`
	Hits      int    `json:"hits"`
	Changed   bool   `json:"changed"`
	FindingID int64  `json:"finding_id,omitempty"`
}

// RecordTripwireSuspect advances an asset's tripwire state and ensures exactly
// one observation finding exists for the (task, asset) pair. Repeating the call
// is safe: the state is monotonic and the finding is reused.
func (d *DB) RecordTripwireSuspect(req TripwireSuspectRequest) (TripwireResult, error) {
	if req.AssetID <= 0 {
		return TripwireResult{}, errors.New("asset id is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return TripwireResult{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	var state string
	var hits int
	err = tx.QueryRow(`
UPDATE assets
SET tripwire_hits = tripwire_hits + CASE WHEN tripwire_state='excluded' THEN 0 ELSE 1 END
WHERE id=$1
RETURNING tripwire_state, tripwire_hits`, req.AssetID).Scan(&state, &hits)
	if errors.Is(err, sql.ErrNoRows) {
		return TripwireResult{}, fmt.Errorf("asset %d not found", req.AssetID)
	}
	if err != nil {
		return TripwireResult{}, err
	}

	next := nextTripwireState(state, hits, req.Config)
	res := TripwireResult{AssetID: req.AssetID, State: state, Hits: hits}
	if next != state {
		if _, err := tx.Exec(`UPDATE assets SET tripwire_state=$1 WHERE id=$2`, next, req.AssetID); err != nil {
			return TripwireResult{}, err
		}
		res.State = next
		res.Changed = true
	}

	if req.TaskID > 0 {
		findingID, err := ensureTripwireFinding(tx, req)
		if err != nil {
			return TripwireResult{}, err
		}
		res.FindingID = findingID
	}
	if err := tx.Commit(); err != nil {
		return TripwireResult{}, err
	}
	return res, nil
}

func ensureTripwireFinding(tx *sql.Tx, req TripwireSuspectRequest) (int64, error) {
	var id int64
	err := tx.QueryRow(`
SELECT id FROM findings
WHERE task_id=$1 AND vulnclass=$2 AND asset_ids @> jsonb_build_array($3::bigint)
ORDER BY id LIMIT 1`, req.TaskID, TripwireFindingVulnClass, req.AssetID).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	assetIDs, _ := json.Marshal([]int64{req.AssetID})
	summary := req.Reason
	if summary == "" {
		summary = "Asset halted by tripwire: suspected analysis infrastructure"
	}
	err = tx.QueryRow(`
INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
VALUES ($1, NULLIF($2,0), $3, $4, $5, $6, $7, $8, $9)
RETURNING id`,
		req.TaskID, req.NodeID, TripwireFindingVulnClass,
		"Tripwire suspect: asset halted", SeverityLow,
		summary, summary, "guard", string(assetIDs)).Scan(&id)
	return id, err
}

// RecordTripwireSuspect is the AssetStore-facing shorthand used by the agent
// fact path.
func (s *AssetStore) RecordTripwireSuspect(taskID, assetID, nodeID int64, reason string) (TripwireResult, error) {
	return s.db.RecordTripwireSuspect(TripwireSuspectRequest{
		TaskID: taskID, AssetID: assetID, NodeID: nodeID, Reason: reason,
	})
}

// TripwireAsset is one halted asset in a task.
type TripwireAsset struct {
	AssetID int64  `json:"asset_id"`
	Label   string `json:"label"`
	State   string `json:"state"`
	Hits    int    `json:"hits"`
}

// ListTripwireAssets returns a task's non-normal assets.
func (d *DB) ListTripwireAssets(taskID int64) ([]TripwireAsset, error) {
	rows, err := d.Query(`
SELECT id, COALESCE(NULLIF(url,''), NULLIF(domain,''), NULLIF(ip,''), NULLIF(app_name,''), ''),
       tripwire_state, tripwire_hits
FROM assets
WHERE $1 = ANY(task_ids) AND tripwire_state <> 'normal'
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TripwireAsset{}
	for rows.Next() {
		var a TripwireAsset
		if err := rows.Scan(&a.AssetID, &a.Label, &a.State, &a.Hits); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

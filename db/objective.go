package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// Objective is a per-task, machine-checkable stop condition. Empty fields take
// the default: one confirmed high-or-critical finding per asset. It is evaluated
// in Go; no LLM call is involved.
type Objective struct {
	Kind        string `json:"kind,omitempty"`
	MinSeverity string `json:"min_severity,omitempty"`
	PerAsset    int    `json:"per_asset,omitempty"`
}

// ObjectiveKindConfirmedSeverityPerAsset is the only implemented stop condition.
const ObjectiveKindConfirmedSeverityPerAsset = "confirmed_severity_per_asset"

// DefaultObjective is the zero-config stop condition.
func DefaultObjective() Objective {
	return Objective{
		Kind:        ObjectiveKindConfirmedSeverityPerAsset,
		MinSeverity: SeverityHigh,
		PerAsset:    1,
	}
}

// ParseObjective decodes a stored objective, filling defaults for absent fields.
func ParseObjective(raw []byte) Objective {
	var o Objective
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &o)
	}
	return o.normalized()
}

func (o Objective) normalized() Objective {
	if o.Kind != ObjectiveKindConfirmedSeverityPerAsset {
		o.Kind = ObjectiveKindConfirmedSeverityPerAsset
	}
	if !ValidSeverity(o.MinSeverity) {
		o.MinSeverity = SeverityHigh
	}
	if o.PerAsset <= 0 {
		o.PerAsset = 1
	}
	return o
}

// ObjectiveAssetState is one asset's progress toward the objective.
type ObjectiveAssetState struct {
	AssetID          int64
	ConfirmedAtLeast int
}

// ObjectiveState is the evidence a predicate reads. It is built from the graph
// by taskObjectiveState, never by an LLM.
type ObjectiveState struct {
	Assets []ObjectiveAssetState
	// OnlyBannerCVE is true when every confirmed finding that counts toward the
	// objective is class banner-cve. A banner match is a version string, not a
	// foothold.
	OnlyBannerCVE bool
	// FootholdFact is true when the task graph holds a fact whose payload says
	// produces: foothold.
	FootholdFact bool
}

// ObjectiveResult is the machine verdict plus a human-readable reason.
type ObjectiveResult struct {
	Met    bool   `json:"met"`
	Reason string `json:"reason"`
}

// severitySQL is a closed-set SQL literal for severities at or above min.
func severitySQL(min string) string {
	switch min {
	case SeverityCritical:
		return "('critical')"
	case SeverityHigh:
		return "('high','critical')"
	case SeverityMedium:
		return "('medium','high','critical')"
	default:
		return "('low','medium','high','critical')"
	}
}

// EvaluateObjective is the pure predicate: it reports whether this task's
// stop condition is met. No assets means "not met".
func EvaluateObjective(o Objective, st ObjectiveState) ObjectiveResult {
	o = o.normalized()
	if len(st.Assets) == 0 {
		return ObjectiveResult{Reason: "no assets to satisfy the objective"}
	}
	for _, a := range st.Assets {
		if a.ConfirmedAtLeast < o.PerAsset {
			return ObjectiveResult{Reason: fmt.Sprintf(
				"asset %d has %d confirmed %s-or-higher findings; need %d",
				a.AssetID, a.ConfirmedAtLeast, o.MinSeverity, o.PerAsset)}
		}
	}
	// A banner-cve match is a version string, not a foothold. If every confirmed
	// finding that satisfies the count is class banner-cve and no foothold fact
	// exists, the objective is not met.
	if st.OnlyBannerCVE && !st.FootholdFact {
		return ObjectiveResult{Reason: "only banner-cve findings confirmed and no foothold fact"}
	}
	return ObjectiveResult{Met: true, Reason: fmt.Sprintf(
		"all %d assets have at least %d confirmed %s-or-higher finding(s)",
		len(st.Assets), o.PerAsset, o.MinSeverity)}
}

// TaskObjective loads one task's objective (defaults when the stored object is
// empty). Returns sql.ErrNoRows when the task does not exist.
func (d *DB) TaskObjective(taskID int64) (Objective, error) {
	var raw []byte
	if err := d.QueryRow(
		`SELECT objective FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID,
	).Scan(&raw); err != nil {
		return Objective{}, err
	}
	return ParseObjective(raw), nil
}

// SetTaskObjective persists a task's objective.
func (d *DB) SetTaskObjective(taskID int64, o Objective) error {
	raw, err := json.Marshal(o.normalized())
	if err != nil {
		return err
	}
	res, err := d.Exec(
		`UPDATE tasks SET objective=$1 WHERE id=$2 AND deleted_at IS NULL`, raw, taskID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// taskObjectiveState loads the per-asset confirmed-finding counts for a task.
func (d *DB) taskObjectiveState(taskID int64, o Objective) (ObjectiveState, error) {
	severities := severitySQL(o.MinSeverity)
	rows, err := d.Query(fmt.Sprintf(`
SELECT a.id, count(f.id)
FROM assets a
LEFT JOIN findings f ON f.task_id=$1
  AND f.status NOT IN ('false_positive','ignored','duplicate')
  AND COALESCE(f.verdict,'confirmed') = 'confirmed' 
  AND f.severity IN %s
  AND f.asset_ids @> jsonb_build_array(a.id)
WHERE $1 = ANY(a.task_ids) AND a.tripwire_state = 'normal'
GROUP BY a.id
ORDER BY a.id`, severities), taskID)
	if err != nil {
		return ObjectiveState{}, err
	}
	defer rows.Close()
	st := ObjectiveState{}
	for rows.Next() {
		var a ObjectiveAssetState
		if err := rows.Scan(&a.AssetID, &a.ConfirmedAtLeast); err != nil {
			return ObjectiveState{}, err
		}
		st.Assets = append(st.Assets, a)
	}
	if err := rows.Err(); err != nil {
		return ObjectiveState{}, err
	}

	// Count the confirmed findings that satisfy the severity threshold, and how
	// many of them are banner-cve, so the predicate can refuse a task whose only
	// confirmed findings are version banners.
	var total, banner int
	if err := d.QueryRow(fmt.Sprintf(`
SELECT count(*), count(*) FILTER (WHERE f.vulnclass='banner-cve')
FROM findings f
WHERE f.task_id=$1
  AND f.status NOT IN ('false_positive','ignored','duplicate')
  AND COALESCE(f.verdict,'confirmed') = 'confirmed'
  AND f.severity IN %s
  AND EXISTS (
    SELECT 1 FROM assets a
    WHERE $1 = ANY(a.task_ids) AND a.tripwire_state='normal'
      AND f.asset_ids @> jsonb_build_array(a.id)
  )`, severities), taskID).Scan(&total, &banner); err != nil {
		return ObjectiveState{}, err
	}
	st.OnlyBannerCVE = total > 0 && total == banner

	// A foothold fact: a fact node whose payload says produces: foothold.
	if err := d.QueryRow(`SELECT EXISTS(
	SELECT 1 FROM exploration_nodes n
	JOIN tasks t ON t.exploration_id = n.exploration_id
	WHERE t.id=$1 AND n.kind='fact' AND n.payload->>'produces' = 'foothold'
)`, taskID).Scan(&st.FootholdFact); err != nil {
		return ObjectiveState{}, err
	}
	return st, nil
}

// EvaluateTaskObjective loads and evaluates a task's objective.
func (d *DB) EvaluateTaskObjective(taskID int64) (Objective, ObjectiveResult, error) {
	o, err := d.TaskObjective(taskID)
	if err != nil {
		return Objective{}, ObjectiveResult{}, err
	}
	st, err := d.taskObjectiveState(taskID, o)
	if err != nil {
		return o, ObjectiveResult{}, err
	}
	return o, EvaluateObjective(o, st), nil
}

package db

import "fmt"

const ProjectionReasonPlannerError = "planner_error"

// ProjectionWatermarks is the durable planner projection state for one graph.
// Reason is a fixed code, never a provider error, so graph readers cannot expose
// credentials or endpoint details through a failed planner round.
type ProjectionWatermarks struct {
	Desired   int64  `json:"desired_watermark"`
	Committed int64  `json:"committed_watermark"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
}

func (s *ExplorationStore) ProjectionWatermarks() (ProjectionWatermarks, error) {
	var out ProjectionWatermarks
	err := s.db.QueryRow(`SELECT projection_desired_watermark, projection_committed_watermark, projection_state, projection_reason
FROM explorations WHERE id=$1`, s.expID).
		Scan(&out.Desired, &out.Committed, &out.State, &out.Reason)
	return out, err
}

// CommitProjection marks a planner snapshot as consumed. Later graph writes stay
// pending because the conditional update never commits past the supplied snapshot.
func (s *ExplorationStore) CommitProjection(watermark int64) (bool, error) {
	if watermark < 0 {
		return false, fmt.Errorf("projection watermark must not be negative")
	}
	res, err := s.db.Exec(`UPDATE explorations
SET projection_committed_watermark=GREATEST(projection_committed_watermark, $2), projection_state='healthy', projection_reason='', updated_at=now()
WHERE id=$1 AND projection_committed_watermark < $2 AND $2 <= projection_desired_watermark`, s.expID, watermark)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DegradeProjection records a failed planner projection for a still-pending
// snapshot. The reason is deliberately a fixed safe code, never raw error text.
func (s *ExplorationStore) DegradeProjection(watermark int64, reason string) (bool, error) {
	if watermark < 0 {
		return false, fmt.Errorf("projection watermark must not be negative")
	}
	if reason != ProjectionReasonPlannerError {
		return false, fmt.Errorf("invalid projection degradation reason %q", reason)
	}
	res, err := s.db.Exec(`UPDATE explorations
SET projection_state='degraded', projection_reason=$3, updated_at=now()
WHERE id=$1 AND projection_committed_watermark < $2 AND $2 <= projection_desired_watermark`, s.expID, watermark, reason)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

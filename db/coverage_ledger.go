package db

import (
	"fmt"
	"sort"
	"strings"
)

// Boundary x attack-class coverage ledger. This is additive to the asset-%
// coverage metric: asset coverage answers "how many known assets were touched",
// the ledger answers "which attack classes were actually exercised against each
// trust boundary". Statuses: pending, covered, not_applicable, skipped.
var (
	CoverageBoundaries      = []string{"external", "authenticated", "internal"}
	CoverageClasses         = []string{"recon", "web", "auth", "api", "cloud"}
	RequiredCoverageClasses = []string{"recon", "web", "auth", "api"}
)

const (
	CoverageStatusPending       = "pending"
	CoverageStatusCovered       = "covered"
	CoverageStatusNotApplicable = "not_applicable"
	CoverageStatusSkipped       = "skipped"
)

// CoverageLedgerRow is one boundary x class cell.
type CoverageLedgerRow struct {
	TaskID   int64
	Boundary string
	Class    string
	Status   string
}

// ValidCoverageStatus reports whether status is a known ledger state.
func ValidCoverageStatus(status string) bool {
	switch status {
	case CoverageStatusPending, CoverageStatusCovered, CoverageStatusNotApplicable, CoverageStatusSkipped:
		return true
	}
	return false
}

// SeedCoverageLedger creates the full boundary x class grid for a task. Existing
// cells keep their status, so re-seeding on resume is harmless.
func (d *DB) SeedCoverageLedger(taskID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("coverage ledger: task id is required")
	}
	for _, boundary := range CoverageBoundaries {
		for _, class := range CoverageClasses {
			if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, boundary, class, status)
VALUES($1,$2,$3,$4) ON CONFLICT (task_id, boundary, class) DO NOTHING`,
				taskID, boundary, class, CoverageStatusPending); err != nil {
				return fmt.Errorf("coverage ledger seed: %w", err)
			}
		}
	}
	return nil
}

// SetCoverageStatus marks one ledger cell. An unknown cell is inserted.
func (d *DB) SetCoverageStatus(taskID int64, boundary, class, status string) error {
	if taskID <= 0 || strings.TrimSpace(boundary) == "" || strings.TrimSpace(class) == "" {
		return fmt.Errorf("coverage ledger: task, boundary and class are required")
	}
	if !ValidCoverageStatus(status) {
		return fmt.Errorf("coverage ledger: invalid status %q", status)
	}
	_, err := d.Exec(`INSERT INTO coverage_ledger(task_id, boundary, class, status, updated_at)
VALUES($1,$2,$3,$4,now())
ON CONFLICT (task_id, boundary, class) DO UPDATE SET status=EXCLUDED.status, updated_at=now()`,
		taskID, strings.TrimSpace(boundary), strings.TrimSpace(class), status)
	return err
}

// ListCoverageLedger returns a task's ledger ordered by boundary then class.
func (d *DB) ListCoverageLedger(taskID int64) ([]CoverageLedgerRow, error) {
	rows, err := d.Query(`SELECT task_id, boundary, class, status FROM coverage_ledger
WHERE task_id=$1 ORDER BY boundary, class`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CoverageLedgerRow
	for rows.Next() {
		var row CoverageLedgerRow
		if err := rows.Scan(&row.TaskID, &row.Boundary, &row.Class, &row.Status); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ValidateCoverageLedger reports the required attack classes that have no
// covered/not_applicable cell on any boundary.
func (d *DB) ValidateCoverageLedger(taskID int64) ([]string, error) {
	rows, err := d.ListCoverageLedger(taskID)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, row := range rows {
		if row.Status == CoverageStatusCovered || row.Status == CoverageStatusNotApplicable {
			done[row.Class] = true
		}
	}
	var missing []string
	for _, class := range RequiredCoverageClasses {
		if !done[class] {
			missing = append(missing, class)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

// CoverageLedgerSummary returns the planner-facing aggregate (counts per status
// and the missing required classes) without changing asset-% coverage.
func (s *ExplorationStore) CoverageLedgerSummary() map[string]any {
	if s == nil || s.db == nil {
		return nil
	}
	rows, err := s.db.ListCoverageLedger(s.expID)
	if err != nil {
		return nil
	}
	counts := map[string]int{}
	for _, row := range rows {
		counts[row.Status]++
	}
	missing, _ := s.db.ValidateCoverageLedger(s.expID)
	return map[string]any{
		"cells":    len(rows),
		"counts":   counts,
		"missing":  missing,
		"required": RequiredCoverageClasses,
	}
}

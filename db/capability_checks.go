package db

import (
	"errors"
	"strings"
	"time"
)

const (
	CapabilityCheckImplemented = "implemented"
	CapabilityCheckTested      = "tested"
	CapabilityCheckUnsupported = "unsupported"
)

// CapabilityCheckRecorder is an interface for persisting capability decisions.
type CapabilityCheckRecorder interface {
	CreateCapabilityCheck(c CapabilityCheck) (*CapabilityCheck, error)
}

// CapabilityCheck records an implemented, tested, or unsupported capability.
type CapabilityCheck struct {
	ID            int64         `json:"id"`
	Technique     string        `json:"technique"`
	CheckID       string        `json:"check_id"`
	ReadOnly      bool          `json:"read_only"`
	Status        string        `json:"status"`
	Duration      time.Duration `json:"duration"`
	FailureReason string        `json:"failure_reason,omitempty"`
	EvidenceRef   string        `json:"evidence_ref,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
}

func validateCapabilityCheck(c CapabilityCheck) error {
	if strings.TrimSpace(c.Technique) == "" || strings.TrimSpace(c.CheckID) == "" {
		return errors.New("technique and check_id are required")
	}
	if c.Duration < 0 {
		return errors.New("duration must not be negative")
	}
	switch c.Status {
	case CapabilityCheckImplemented, CapabilityCheckTested, CapabilityCheckUnsupported:
		return nil
	default:
		return errors.New("invalid capability check status")
	}
}

// CreateCapabilityCheck inserts one capability decision record.
func (d *DB) CreateCapabilityCheck(c CapabilityCheck) (*CapabilityCheck, error) {
	if err := validateCapabilityCheck(c); err != nil {
		return nil, err
	}
	err := d.QueryRow(`INSERT INTO capability_checks
    (technique,check_id,read_only,status,duration_ms,failure_reason,evidence_ref)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id,created_at`, c.Technique, c.CheckID, c.ReadOnly, c.Status,
		c.Duration.Milliseconds(), c.FailureReason, c.EvidenceRef).Scan(&c.ID, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func scanCapabilityCheck(row interface{ Scan(...any) error }) (*CapabilityCheck, error) {
	var c CapabilityCheck
	var durationMS int64
	err := row.Scan(&c.ID, &c.Technique, &c.CheckID, &c.ReadOnly, &c.Status,
		&durationMS, &c.FailureReason, &c.EvidenceRef, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.Duration = time.Duration(durationMS) * time.Millisecond
	return &c, nil
}

// CapabilityCheck returns a capability decision record by ID.
func (d *DB) CapabilityCheck(id int64) (*CapabilityCheck, error) {
	return scanCapabilityCheck(d.QueryRow(`SELECT id,technique,check_id,read_only,status,
duration_ms,failure_reason,evidence_ref,created_at FROM capability_checks WHERE id=$1`, id))
}

// ListCapabilityChecks returns capability checks matching technique in descending order by ID.
func (d *DB) ListCapabilityChecks(technique string) ([]CapabilityCheck, error) {
	rows, err := d.Query(`SELECT id,technique,check_id,read_only,status,
duration_ms,failure_reason,evidence_ref,created_at FROM capability_checks WHERE technique=$1 ORDER BY id DESC`, technique)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityCheck
	for rows.Next() {
		c, err := scanCapabilityCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// LatestCapabilityCheck returns the most recent capability check for a technique and check_id.
func (d *DB) LatestCapabilityCheck(technique, checkID string) (*CapabilityCheck, error) {
	return scanCapabilityCheck(d.QueryRow(`SELECT id,technique,check_id,read_only,status,
duration_ms,failure_reason,evidence_ref,created_at FROM capability_checks WHERE technique=$1 AND check_id=$2 ORDER BY id DESC LIMIT 1`, technique, checkID))
}

// UpdateCapabilityCheck replaces a capability decision record's mutable fields.
func (d *DB) UpdateCapabilityCheck(c CapabilityCheck) error {
	if c.ID == 0 {
		return errors.New("capability check id is required")
	}
	if err := validateCapabilityCheck(c); err != nil {
		return err
	}
	result, err := d.Exec(`UPDATE capability_checks SET technique=$2,check_id=$3,read_only=$4,
status=$5,duration_ms=$6,failure_reason=$7,evidence_ref=$8 WHERE id=$1`, c.ID,
		c.Technique, c.CheckID, c.ReadOnly, c.Status, c.Duration.Milliseconds(),
		c.FailureReason, c.EvidenceRef)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("capability check not found")
	}
	return nil
}

// DeleteCapabilityCheck removes a capability decision record.
func (d *DB) DeleteCapabilityCheck(id int64) error {
	_, err := d.Exec(`DELETE FROM capability_checks WHERE id=$1`, id)
	return err
}

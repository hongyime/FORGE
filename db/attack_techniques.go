package db

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

//go:embed mitre_attack_data.json
var defaultMitreAttackData []byte

// AttackTechnique represents an ATT&CK technique record mapped to its tactic and FORGE status.
type AttackTechnique struct {
	ID          int64     `json:"id"`
	TechniqueID string    `json:"technique_id"`
	Name        string    `json:"name"`
	Tactic      string    `json:"tactic"`
	Status      string    `json:"status"`
	Description string    `json:"description,omitempty"`
	URL         string    `json:"url,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func validateAttackTechnique(t AttackTechnique) error {
	if strings.TrimSpace(t.TechniqueID) == "" {
		return errors.New("technique_id is required")
	}
	if strings.TrimSpace(t.Tactic) == "" {
		return errors.New("tactic is required")
	}
	switch t.Status {
	case CapabilityCheckImplemented, CapabilityCheckTested, CapabilityCheckUnsupported:
		return nil
	default:
		return fmt.Errorf("invalid attack technique status %q; must be implemented, tested, or unsupported", t.Status)
	}
}

func scanAttackTechnique(row interface{ Scan(...any) error }) (*AttackTechnique, error) {
	var t AttackTechnique
	err := row.Scan(&t.ID, &t.TechniqueID, &t.Name, &t.Tactic, &t.Status,
		&t.Description, &t.URL, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpsertAttackTechnique inserts or updates an ATT&CK technique record.
// If the technique already exists, it updates metadata while preserving status unless status is explicitly provided.
func (d *DB) UpsertAttackTechnique(t AttackTechnique) (*AttackTechnique, error) {
	if t.Status == "" {
		t.Status = CapabilityCheckUnsupported
	}
	if err := validateAttackTechnique(t); err != nil {
		return nil, err
	}

	err := d.QueryRow(`INSERT INTO attack_techniques
    (technique_id, name, tactic, status, description, url, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, now())
ON CONFLICT (technique_id) DO UPDATE SET
    name = EXCLUDED.name,
    tactic = EXCLUDED.tactic,
    status = EXCLUDED.status,
    description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE attack_techniques.description END,
    url = CASE WHEN EXCLUDED.url <> '' THEN EXCLUDED.url ELSE attack_techniques.url END,
    updated_at = now()
RETURNING id, technique_id, name, tactic, status, description, url, created_at, updated_at`,
		t.TechniqueID, t.Name, t.Tactic, t.Status, t.Description, t.URL).
		Scan(&t.ID, &t.TechniqueID, &t.Name, &t.Tactic, &t.Status, &t.Description, &t.URL, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// GetAttackTechnique retrieves an ATT&CK technique by its technique ID (e.g. "T1059").
func (d *DB) GetAttackTechnique(techniqueID string) (*AttackTechnique, error) {
	id := strings.TrimSpace(techniqueID)
	if id == "" {
		return nil, errors.New("technique_id is required")
	}
	return scanAttackTechnique(d.QueryRow(`SELECT id, technique_id, name, tactic, status,
description, url, created_at, updated_at FROM attack_techniques WHERE technique_id = $1`, id))
}

// LookupTechnique returns the tactic and status for a given ATT&CK technique ID.
func (d *DB) LookupTechnique(techniqueID string) (tactic string, status string, err error) {
	tech, err := d.GetAttackTechnique(techniqueID)
	if err != nil {
		return "", "", err
	}
	return tech.Tactic, tech.Status, nil
}

// UpdateAttackTechniqueStatus changes the status enum of a technique (implemented, tested, unsupported).
func (d *DB) UpdateAttackTechniqueStatus(techniqueID string, status string) error {
	id := strings.TrimSpace(techniqueID)
	if id == "" {
		return errors.New("technique_id is required")
	}
	switch status {
	case CapabilityCheckImplemented, CapabilityCheckTested, CapabilityCheckUnsupported:
	default:
		return fmt.Errorf("invalid attack technique status %q", status)
	}

	result, err := d.Exec(`UPDATE attack_techniques SET status = $2, updated_at = now() WHERE technique_id = $1`, id, status)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("attack technique %q not found", id)
	}
	return nil
}

// ListAttackTechniques lists techniques, optionally filtering by tactic or status.
func (d *DB) ListAttackTechniques(tactic, status string) ([]*AttackTechnique, error) {
	query := `SELECT id, technique_id, name, tactic, status, description, url, created_at, updated_at
FROM attack_techniques WHERE 1=1`
	var args []any
	if t := strings.TrimSpace(tactic); t != "" {
		args = append(args, t)
		query += fmt.Sprintf(" AND tactic ILIKE '%%' || $%d || '%%'", len(args))
	}
	if s := strings.TrimSpace(status); s != "" {
		args = append(args, s)
		query += fmt.Sprintf(" AND status = $%d", len(args))
	}
	query += " ORDER BY technique_id ASC"

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*AttackTechnique
	for rows.Next() {
		t, err := scanAttackTechnique(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// STIX parsing structures for raw MITRE CTI enterprise-attack.json bundles.
type stixBundle struct {
	Type    string       `json:"type"`
	Objects []stixObject `json:"objects"`
}

type stixExternalRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url"`
}

type stixKillChainPhase struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

type stixObject struct {
	Type               string               `json:"type"`
	Name               string               `json:"name"`
	Description        string               `json:"description"`
	Revoked            bool                 `json:"revoked"`
	Deprecated         bool                 `json:"x_mitre_deprecated"`
	ExternalReferences []stixExternalRef    `json:"external_references"`
	KillChainPhases    []stixKillChainPhase `json:"kill_chain_phases"`
}

// LoadAttackTechniquesFromMITRECTI parses MITRE CTI data from reader (supporting both
// raw STIX 2.0 bundles and normalized technique JSON lists) and loads them into the DB.
func (d *DB) LoadAttackTechniquesFromMITRECTI(r io.Reader) (int, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, fmt.Errorf("reading MITRE data: %w", err)
	}

	// Try STIX 2.0 bundle first
	var bundle stixBundle
	if err := json.Unmarshal(data, &bundle); err == nil && len(bundle.Objects) > 0 {
		return d.loadFromSTIXObjects(bundle.Objects)
	}

	// Fallback to normalized []AttackTechnique list
	var list []AttackTechnique
	if err := json.Unmarshal(data, &list); err == nil && len(list) > 0 {
		return d.loadNormalizedList(list)
	}

	return 0, errors.New("unrecognized MITRE ATT&CK data format: expected STIX 2.0 bundle or normalized technique array")
}

func (d *DB) loadFromSTIXObjects(objects []stixObject) (int, error) {
	count := 0
	for _, obj := range objects {
		if obj.Type != "attack-pattern" || obj.Revoked || obj.Deprecated {
			continue
		}
		var techID, techURL string
		for _, ref := range obj.ExternalReferences {
			if ref.SourceName == "mitre-attack" && strings.HasPrefix(ref.ExternalID, "T") {
				techID = ref.ExternalID
				techURL = ref.URL
				break
			}
		}
		if techID == "" {
			continue
		}

		var tactics []string
		for _, phase := range obj.KillChainPhases {
			if phase.KillChainName == "mitre-attack" && phase.PhaseName != "" {
				tactics = append(tactics, phase.PhaseName)
			}
		}
		tacticStr := strings.Join(tactics, ",")
		if tacticStr == "" {
			tacticStr = "unknown"
		}

		_, err := d.UpsertAttackTechnique(AttackTechnique{
			TechniqueID: techID,
			Name:        obj.Name,
			Tactic:      tacticStr,
			Status:      CapabilityCheckUnsupported,
			Description: obj.Description,
			URL:         techURL,
		})
		if err != nil {
			return count, fmt.Errorf("upserting %s: %w", techID, err)
		}
		count++
	}
	return count, nil
}

func (d *DB) loadNormalizedList(list []AttackTechnique) (int, error) {
	count := 0
	for _, t := range list {
		if t.Status == "" {
			t.Status = CapabilityCheckUnsupported
		}
		_, err := d.UpsertAttackTechnique(t)
		if err != nil {
			return count, fmt.Errorf("upserting %s: %w", t.TechniqueID, err)
		}
		count++
	}
	return count, nil
}

// LoadDefaultAttackTechniques seeds the database with the bundled MITRE ATT&CK enterprise dataset.
func (d *DB) LoadDefaultAttackTechniques() (int, error) {
	return d.LoadAttackTechniquesFromMITRECTI(strings.NewReader(string(defaultMitreAttackData)))
}

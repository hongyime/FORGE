package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Standard edge types for asset relationship graphs.
const (
	EdgeTypeSubdomainOf    = "subdomain_of"
	EdgeTypeHosts          = "hosts"
	EdgeTypeHostedOn       = "hosted_on"
	EdgeTypeRoutesTo       = "routes_to"
	EdgeTypeAccesses       = "accesses"
	EdgeTypePivotsTo       = "pivots_to"
	EdgeTypeDependsOn      = "depends_on"
	EdgeTypeSameSegment    = "same_segment"
	EdgeTypeOwnedByCompany = "owned_by_company"
	EdgeTypeCompanyAsset   = "company_asset"
	EdgeTypeExposes        = "exposes"
	EdgeTypeConnectsTo     = "connects_to"
	// Cross-org trust and supply-chain edges.
	EdgeTypeTrusts        = "trusts"
	EdgeTypeFederatesWith = "federates_with"
	EdgeTypeDelegatesTo   = "delegates_to"
	EdgeTypeBuilds        = "builds"
	EdgeTypePublishesTo   = "publishes_to"
)

var ValidEdgeTypes = map[string]bool{
	EdgeTypeSubdomainOf:    true,
	EdgeTypeHosts:          true,
	EdgeTypeHostedOn:       true,
	EdgeTypeRoutesTo:       true,
	EdgeTypeAccesses:       true,
	EdgeTypePivotsTo:       true,
	EdgeTypeDependsOn:      true,
	EdgeTypeSameSegment:    true,
	EdgeTypeOwnedByCompany: true,
	EdgeTypeCompanyAsset:   true,
	EdgeTypeExposes:        true,
	EdgeTypeConnectsTo:     true,
	EdgeTypeTrusts:         true,
	EdgeTypeFederatesWith:  true,
	EdgeTypeDelegatesTo:    true,
	EdgeTypeBuilds:         true,
	EdgeTypePublishesTo:    true,
}

// AssetRelationship represents a directed edge between two assets in the attack/asset graph.
type AssetRelationship struct {
	ID          int64     `json:"id"`
	FromAssetID int64     `json:"from_asset_id"`
	ToAssetID   int64     `json:"to_asset_id"`
	EdgeType    string    `json:"edge_type"`
	EvidenceRef string    `json:"evidence_ref,omitempty"`
	Weight      float64   `json:"weight"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// UnmarshalJSON supports both from_asset_id/to_asset_id and from_asset/to_asset JSON keys.
func (r *AssetRelationship) UnmarshalJSON(b []byte) error {
	type Alias AssetRelationship
	var aux struct {
		Alias
		FromAsset *int64 `json:"from_asset"`
		ToAsset   *int64 `json:"to_asset"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*r = AssetRelationship(aux.Alias)
	if aux.FromAsset != nil && r.FromAssetID == 0 {
		r.FromAssetID = *aux.FromAsset
	}
	if aux.ToAsset != nil && r.ToAssetID == 0 {
		r.ToAssetID = *aux.ToAsset
	}
	return nil
}

// FromAsset returns FromAssetID as convenience alias.
func (r *AssetRelationship) FromAsset() int64 { return r.FromAssetID }

// ToAsset returns ToAssetID as convenience alias.
func (r *AssetRelationship) ToAsset() int64 { return r.ToAssetID }

func validateAssetRelationship(r *AssetRelationship) error {
	if r.FromAssetID <= 0 {
		return errors.New("from_asset is required and must be positive")
	}
	if r.ToAssetID <= 0 {
		return errors.New("to_asset is required and must be positive")
	}
	if r.FromAssetID == r.ToAssetID {
		return errors.New("self-referential relationships (from_asset == to_asset) are not permitted")
	}
	r.EdgeType = strings.TrimSpace(r.EdgeType)
	if r.EdgeType == "" {
		return errors.New("edge_type is required")
	}
	if !ValidEdgeTypes[r.EdgeType] {
		return fmt.Errorf("invalid edge_type %q", r.EdgeType)
	}
	if r.Weight <= 0 {
		r.Weight = 1.0
	}
	return nil
}

func scanAssetRelationship(row interface{ Scan(...any) error }) (*AssetRelationship, error) {
	var r AssetRelationship
	err := row.Scan(&r.ID, &r.FromAssetID, &r.ToAssetID, &r.EdgeType, &r.EvidenceRef, &r.Weight, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// CreateAssetRelationship inserts one asset relationship edge.
func (d *DB) CreateAssetRelationship(r AssetRelationship) (*AssetRelationship, error) {
	if err := validateAssetRelationship(&r); err != nil {
		return nil, err
	}

	err := d.QueryRow(`INSERT INTO asset_relationships
    (from_asset_id, to_asset_id, edge_type, evidence_ref, weight)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (from_asset_id, to_asset_id, edge_type) DO UPDATE SET
    evidence_ref = CASE WHEN EXCLUDED.evidence_ref <> '' THEN EXCLUDED.evidence_ref ELSE asset_relationships.evidence_ref END,
    weight = EXCLUDED.weight,
    updated_at = now()
RETURNING id, from_asset_id, to_asset_id, edge_type, evidence_ref, weight, created_at, updated_at`,
		r.FromAssetID, r.ToAssetID, r.EdgeType, r.EvidenceRef, r.Weight).
		Scan(&r.ID, &r.FromAssetID, &r.ToAssetID, &r.EdgeType, &r.EvidenceRef, &r.Weight, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// CreateAssetRelationship writes an asset-graph edge through the asset store.
func (s *AssetStore) CreateAssetRelationship(r AssetRelationship) (*AssetRelationship, error) {
	return s.db.CreateAssetRelationship(r)
}

// GetAssetRelationship fetches an asset relationship by ID.
func (d *DB) GetAssetRelationship(id int64) (*AssetRelationship, error) {
	if id <= 0 {
		return nil, errors.New("invalid relationship id")
	}
	return scanAssetRelationship(d.QueryRow(`SELECT id, from_asset_id, to_asset_id, edge_type,
evidence_ref, weight, created_at, updated_at FROM asset_relationships WHERE id = $1`, id))
}

// FindAssetRelationship looks up a relationship edge by endpoints and edge type.
func (d *DB) FindAssetRelationship(fromID, toID int64, edgeType string) (*AssetRelationship, error) {
	return scanAssetRelationship(d.QueryRow(`SELECT id, from_asset_id, to_asset_id, edge_type,
evidence_ref, weight, created_at, updated_at FROM asset_relationships
WHERE from_asset_id = $1 AND to_asset_id = $2 AND edge_type = $3`, fromID, toID, edgeType))
}

// ListAssetRelationships returns relationships matching optional from, to, or edgeType filters.
func (d *DB) ListAssetRelationships(fromID, toID int64, edgeType string) ([]*AssetRelationship, error) {
	query := `SELECT id, from_asset_id, to_asset_id, edge_type, evidence_ref, weight, created_at, updated_at
FROM asset_relationships WHERE 1=1`
	var args []any
	if fromID > 0 {
		args = append(args, fromID)
		query += fmt.Sprintf(" AND from_asset_id = $%d", len(args))
	}
	if toID > 0 {
		args = append(args, toID)
		query += fmt.Sprintf(" AND to_asset_id = $%d", len(args))
	}
	if et := strings.TrimSpace(edgeType); et != "" {
		args = append(args, et)
		query += fmt.Sprintf(" AND edge_type = $%d", len(args))
	}
	query += " ORDER BY id ASC"

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*AssetRelationship
	for rows.Next() {
		r, err := scanAssetRelationship(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteAssetRelationship deletes an asset relationship by ID.
func (d *DB) DeleteAssetRelationship(id int64) error {
	if id <= 0 {
		return errors.New("invalid relationship id")
	}
	res, err := d.Exec(`DELETE FROM asset_relationships WHERE id = $1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("relationship not found")
	}
	return nil
}

package db

import (
	"database/sql"
	"errors"
	"testing"
)

func TestAssetRelationshipEdgeTypesCoverDijkstraGraph(t *testing.T) {
	requiredEdgeTypes := []string{
		"subdomain_of",
		"hosts",
		"hosted_on",
		"routes_to",
		"accesses",
		"pivots_to",
		"depends_on",
		"same_segment",
		"owned_by_company",
		"company_asset",
		"exposes",
		"connects_to",
	}

	for _, et := range requiredEdgeTypes {
		if !ValidEdgeTypes[et] {
			t.Errorf("required edge type %q is not marked valid", et)
		}
	}
}

func TestAssetRelationshipInsertAndReadBack(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	// Clean up any leftovers
	_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE 'edge-test-%' OR ip = '192.168.100.101' OR url LIKE 'http://edge-test-%'`)

	// Create 3 test assets to satisfy foreign key constraints
	var a1ID, a2ID, a3ID int64
	err := d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at)
VALUES ('subdomain', 'edge-test-1.forge.internal', now(), now()) RETURNING id`).Scan(&a1ID)
	if err != nil {
		t.Fatalf("failed to insert asset 1: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, a1ID) })

	err = d.QueryRow(`INSERT INTO assets (type, ip, created_at, updated_at)
VALUES ('ip', '192.168.100.101', now(), now()) RETURNING id`).Scan(&a2ID)
	if err != nil {
		t.Fatalf("failed to insert asset 2: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, a2ID) })

	err = d.QueryRow(`INSERT INTO assets (type, url, created_at, updated_at)
VALUES ('service', 'http://edge-test-1.forge.internal:8080', now(), now()) RETURNING id`).Scan(&a3ID)
	if err != nil {
		t.Fatalf("failed to insert asset 3: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, a3ID) })

	// Insert relationship 1: a1 -> a2 (hosted_on)
	rel1, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: a1ID,
		ToAssetID:   a2ID,
		EdgeType:    EdgeTypeHostedOn,
		EvidenceRef: "dns:a:192.168.100.101",
		Weight:      0.7,
	})
	if err != nil {
		t.Fatalf("failed to create asset relationship: %v", err)
	}
	if rel1.ID == 0 {
		t.Fatal("expected non-zero relationship ID")
	}

	// Insert relationship 2: a1 -> a3 (hosts)
	rel2, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: a1ID,
		ToAssetID:   a3ID,
		EdgeType:    EdgeTypeHosts,
		EvidenceRef: "nmap:http:8080",
		Weight:      0.8,
	})
	if err != nil {
		t.Fatalf("failed to create second relationship: %v", err)
	}

	// Read back by ID
	got, err := d.GetAssetRelationship(rel1.ID)
	if err != nil {
		t.Fatalf("failed to read back relationship: %v", err)
	}
	if got.FromAssetID != a1ID || got.ToAssetID != a2ID || got.EdgeType != EdgeTypeHostedOn ||
		got.EvidenceRef != "dns:a:192.168.100.101" || got.Weight != 0.7 {
		t.Fatalf("read back mismatch: got %#v", got)
	}

	// Read back querying raw SQL with generated from_asset and to_asset columns
	var fromAsset, toAsset int64
	var edgeType, evidenceRef string
	err = d.QueryRow(`SELECT from_asset, to_asset, edge_type, evidence_ref
FROM asset_relationships WHERE id = $1`, rel1.ID).Scan(&fromAsset, &toAsset, &edgeType, &evidenceRef)
	if err != nil {
		t.Fatalf("querying generated from_asset/to_asset columns failed: %v", err)
	}
	if fromAsset != a1ID || toAsset != a2ID || edgeType != EdgeTypeHostedOn || evidenceRef != "dns:a:192.168.100.101" {
		t.Fatalf("generated columns mismatch: from=%d, to=%d, type=%s, ref=%s",
			fromAsset, toAsset, edgeType, evidenceRef)
	}

	// List relationships filtering by fromAssetID
	list, err := d.ListAssetRelationships(a1ID, 0, "")
	if err != nil {
		t.Fatalf("failed to list relationships: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 relationships for asset %d, got %d", a1ID, len(list))
	}

	// Uniqueness constraint check: inserting same endpoints + edge_type updates rather than duplicating
	updated, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: a1ID,
		ToAssetID:   a2ID,
		EdgeType:    EdgeTypeHostedOn,
		EvidenceRef: "dns:a:updated_evidence",
		Weight:      0.5,
	})
	if err != nil {
		t.Fatalf("expected upsert on conflict, got err: %v", err)
	}
	if updated.ID != rel1.ID {
		t.Fatalf("expected same ID %d on upsert, got %d", rel1.ID, updated.ID)
	}
	if updated.EvidenceRef != "dns:a:updated_evidence" || updated.Weight != 0.5 {
		t.Fatalf("upsert fields not updated: %#v", updated)
	}

	// Delete relationship 2
	if err := d.DeleteAssetRelationship(rel2.ID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, err := d.GetAssetRelationship(rel2.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows, got %v", err)
	}

	// Cascade check: deleting asset a1 should cascade-delete rel1
	_, err = d.Exec(`DELETE FROM assets WHERE id = $1`, a1ID)
	if err != nil {
		t.Fatalf("failed to delete asset: %v", err)
	}
	if _, err := d.GetAssetRelationship(rel1.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected cascade deletion of relationship, got %v", err)
	}
}

func TestAssetRelationshipNewTrustEdges(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	// Clean up any leftovers
	_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE 'trust-edge-test-%'`)

	// Create test assets
	var a1ID, a2ID int64
	err := d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at)
VALUES ('subdomain', 'trust-edge-test-1.forge.internal', now(), now()) RETURNING id`).Scan(&a1ID)
	if err != nil {
		t.Fatalf("failed to insert asset 1: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, a1ID) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at)
VALUES ('subdomain', 'trust-edge-test-2.forge.internal', now(), now()) RETURNING id`).Scan(&a2ID)
	if err != nil {
		t.Fatalf("failed to insert asset 2: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, a2ID) })

	// Insert one of each new edge type
	newEdges := []struct {
		edgeType string
	}{
		{EdgeTypeTrusts},
		{EdgeTypeFederatesWith},
		{EdgeTypeDelegatesTo},
		{EdgeTypeBuilds},
		{EdgeTypePublishesTo},
	}

	for _, tc := range newEdges {
		rel, err := d.CreateAssetRelationship(AssetRelationship{
			FromAssetID: a1ID,
			ToAssetID:   a2ID,
			EdgeType:    tc.edgeType,
			EvidenceRef: "test:evidence:" + tc.edgeType,
			Weight:      1.0,
		})
		if err != nil {
			t.Fatalf("failed to create %s relationship: %v", tc.edgeType, err)
		}
		if rel.ID == 0 {
			t.Fatalf("expected non-zero relationship ID for %s", tc.edgeType)
		}

		// Read back
		got, err := d.GetAssetRelationship(rel.ID)
		if err != nil {
			t.Fatalf("failed to read back %s relationship: %v", tc.edgeType, err)
		}
		if got.EdgeType != tc.edgeType {
			t.Fatalf("edge type mismatch: got %s, want %s", got.EdgeType, tc.edgeType)
		}

		// Cleanup
		_ = d.DeleteAssetRelationship(rel.ID)
	}

	// Unknown edge type must be rejected
	_, err = d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: a1ID,
		ToAssetID:   a2ID,
		EdgeType:    "unknown_trust_edge",
	})
	if err == nil {
		t.Fatal("expected error for unknown edge type")
	}
}

func TestAssetRelationshipValidation(t *testing.T) {
	// FromAsset <= 0
	r := AssetRelationship{FromAssetID: 0, ToAssetID: 2, EdgeType: EdgeTypeHosts}
	if err := validateAssetRelationship(&r); err == nil {
		t.Fatal("expected error for zero from_asset")
	}

	// ToAsset <= 0
	r = AssetRelationship{FromAssetID: 1, ToAssetID: 0, EdgeType: EdgeTypeHosts}
	if err := validateAssetRelationship(&r); err == nil {
		t.Fatal("expected error for zero to_asset")
	}

	// Self-referential
	r = AssetRelationship{FromAssetID: 1, ToAssetID: 1, EdgeType: EdgeTypeHosts}
	if err := validateAssetRelationship(&r); err == nil {
		t.Fatal("expected error for self-loop")
	}

	// Invalid edge type
	r = AssetRelationship{FromAssetID: 1, ToAssetID: 2, EdgeType: "invalid_edge"}
	if err := validateAssetRelationship(&r); err == nil {
		t.Fatal("expected error for invalid edge type")
	}

	// Weight <= 0 defaults to 1.0
	r = AssetRelationship{FromAssetID: 1, ToAssetID: 2, EdgeType: EdgeTypeHosts, Weight: 0}
	if err := validateAssetRelationship(&r); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if r.Weight != 1.0 {
		t.Fatalf("expected default weight 1.0, got %f", r.Weight)
	}
}

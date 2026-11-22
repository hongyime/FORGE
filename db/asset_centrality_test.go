package db

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"
)

// TestBetweennessCentralitySmallFixtureGraph verifies that standard graph topologies
// produce the expected centrality ranking.
func TestBetweennessCentralitySmallFixtureGraph(t *testing.T) {
	// Fixture 1: Linear chain 1 - 2 - 3 - 4 - 5
	// In an undirected line graph of 5 nodes:
	// Node 3 is the center bottleneck: every shortest path between {1,2} and {4,5} passes through 3.
	// Expected betweenness:
	// 3: 4.0
	// 2: 3.0
	// 4: 3.0
	// 1: 0.0
	// 5: 0.0
	lineEdges := []AssetRelationship{
		{FromAssetID: 1, ToAssetID: 2, Weight: 1.0},
		{FromAssetID: 2, ToAssetID: 3, Weight: 1.0},
		{FromAssetID: 3, ToAssetID: 4, Weight: 1.0},
		{FromAssetID: 4, ToAssetID: 5, Weight: 1.0},
	}

	scores := ComputeBetweennessCentrality(lineEdges, 12, false)
	ranked := RankBetweennessCentrality(scores)

	if len(ranked) != 5 {
		t.Fatalf("expected 5 nodes in ranked output, got %d", len(ranked))
	}

	// Node 3 must be ranked first with score 4.0
	if ranked[0].AssetID != 3 || math.Abs(ranked[0].Score-4.0) > 1e-6 {
		t.Fatalf("expected node 3 at rank 0 with score 4.0, got node %d with score %f",
			ranked[0].AssetID, ranked[0].Score)
	}

	// Nodes 2 and 4 must have score 3.0
	score2 := scores[2]
	score4 := scores[4]
	if math.Abs(score2-3.0) > 1e-6 || math.Abs(score4-3.0) > 1e-6 {
		t.Fatalf("expected nodes 2 and 4 to have score 3.0, got 2:%f, 4:%f", score2, score4)
	}

	// Nodes 1 and 5 must have score 0.0
	if scores[1] != 0.0 || scores[5] != 0.0 {
		t.Fatalf("expected leaf nodes 1 and 5 to have score 0.0, got 1:%f, 5:%f", scores[1], scores[5])
	}

	// Fixture 2: Bridge graph
	// Cluster A: (10, 11) connected to Bridge 20.
	// Cluster B: Bridge 20 connected to (30, 31).
	// All traffic between Cluster A and Cluster B must pass through Bridge 20.
	bridgeEdges := []AssetRelationship{
		{FromAssetID: 10, ToAssetID: 11, Weight: 1.0},
		{FromAssetID: 10, ToAssetID: 20, Weight: 1.0},
		{FromAssetID: 11, ToAssetID: 20, Weight: 1.0},
		{FromAssetID: 20, ToAssetID: 30, Weight: 1.0},
		{FromAssetID: 20, ToAssetID: 31, Weight: 1.0},
		{FromAssetID: 30, ToAssetID: 31, Weight: 1.0},
	}

	bridgeScores := ComputeBetweennessCentrality(bridgeEdges, 12, false)
	bridgeRanked := RankBetweennessCentrality(bridgeScores)

	// Node 20 must be #1 with highest betweenness
	if bridgeRanked[0].AssetID != 20 {
		t.Fatalf("expected bridge node 20 at rank 0, got %d (score %f)",
			bridgeRanked[0].AssetID, bridgeRanked[0].Score)
	}
	// 4 pairs across clusters: (10,30), (10,31), (11,30), (11,31) all traverse node 20
	if math.Abs(bridgeRanked[0].Score-4.0) > 1e-6 {
		t.Fatalf("expected bridge node 20 score 4.0, got %f", bridgeRanked[0].Score)
	}
}

// TestBetweennessCentralityHopBoundEnforcement verifies that maxAttackHops=12 is strictly
// enforced, and no path longer than 12 hops is followed.
func TestBetweennessCentralityHopBoundEnforcement(t *testing.T) {
	// Construct a linear chain of 16 nodes (0 to 15), with 15 edges:
	// N0 - N1 - N2 - ... - N15
	// Distance from N0 to N13 is 13 hops (exceeds maxAttackHops=12).
	// Distance from N0 to N14 is 14 hops.
	// Distance from N0 to N15 is 15 hops.
	var chainEdges []AssetRelationship
	for i := int64(0); i < 15; i++ {
		chainEdges = append(chainEdges, AssetRelationship{
			FromAssetID: i,
			ToAssetID:   i + 1,
			Weight:      1.0,
		})
	}

	// Compute with maxAttackHops = 12
	scoresBounded := ComputeBetweennessCentrality(chainEdges, 12, false)

	// Compute with maxAttackHops = 30 (unbounded)
	scoresUnbounded := ComputeBetweennessCentrality(chainEdges, 30, false)

	// For center node N7:
	// In the unbounded graph, paths of length 13, 14, 15 traversing N7 are included.
	// In the bounded graph (max 12 hops), those paths are pruned and NOT followed.
	centerID := int64(7)
	boundedScore := scoresBounded[centerID]
	unboundedScore := scoresUnbounded[centerID]

	if boundedScore >= unboundedScore {
		t.Fatalf("expected bounded score (%f) to be strictly less than unbounded score (%f) on 15-hop chain",
			boundedScore, unboundedScore)
	}

	// Verify an isolated 13-hop path produces 0 betweenness for intermediate nodes
	// when maxHops=12
	var isolatedPath []AssetRelationship
	for i := int64(100); i < 113; i++ {
		isolatedPath = append(isolatedPath, AssetRelationship{
			FromAssetID: i,
			ToAssetID:   i + 1,
			Weight:      1.0,
		})
	}
	// Total length from 100 to 113 is 13 hops.
	// With maxHops=12, no path between endpoints 100 and 113 is followed.
	isoBounded12 := ComputeBetweennessCentrality(isolatedPath, 12, true)
	isoBounded13 := ComputeBetweennessCentrality(isolatedPath, 13, true)

	// In a directed chain from 100 to 113, the path from 100 to 113 passes through 106.
	// When maxHops=12, distance(100, 113) = 13 > 12, so 113 is unreachable from 100.
	// Thus pairs (100, 113) do not contribute to intermediate nodes.
	diff := isoBounded13[106] - isoBounded12[106]
	if diff <= 0 {
		t.Fatalf("expected intermediate node 106 to have higher score at 13 hops (%f) than 12 hops (%f)",
			isoBounded13[106], isoBounded12[106])
	}
}

// TestBetweennessCentralityDirectedAndWeighted verifies weighted shortest paths
// and directed graph traversal.
func TestBetweennessCentralityDirectedAndWeighted(t *testing.T) {
	// Triangle graph with shortcut:
	// 1 -> 2 (weight 5.0)
	// 1 -> 3 (weight 1.0)
	// 3 -> 2 (weight 1.0)
	// The shortest path from 1 to 2 is 1 -> 3 -> 2 (cost 2.0 < 5.0).
	// Therefore, node 3 lies on the shortest path from 1 to 2 and gets betweenness = 1.0.
	edges := []AssetRelationship{
		{FromAssetID: 1, ToAssetID: 2, Weight: 5.0},
		{FromAssetID: 1, ToAssetID: 3, Weight: 1.0},
		{FromAssetID: 3, ToAssetID: 2, Weight: 1.0},
	}

	scores := ComputeBetweennessCentrality(edges, 12, true)
	if math.Abs(scores[3]-1.0) > 1e-6 {
		t.Fatalf("expected node 3 score to be 1.0, got %f", scores[3])
	}
	if scores[1] != 0.0 || scores[2] != 0.0 {
		t.Fatalf("expected source and sink to have score 0.0, got 1:%f, 2:%f", scores[1], scores[2])
	}
}

func TestComputeAssetBetweennessCentralityFromDB(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE 'cent%.internal'`)

	var id1, id2, id3 int64
	err := d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', 'cent1.internal', now(), now()) RETURNING id`).Scan(&id1)
	if err != nil {
		t.Fatalf("inserting asset 1: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, id1) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', 'cent2.internal', now(), now()) RETURNING id`).Scan(&id2)
	if err != nil {
		t.Fatalf("inserting asset 2: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, id2) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', 'cent3.internal', now(), now()) RETURNING id`).Scan(&id3)
	if err != nil {
		t.Fatalf("inserting asset 3: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, id3) })

	rel1, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: id1, ToAssetID: id2, EdgeType: EdgeTypeConnectsTo, Weight: 1.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetRelationship(rel1.ID) })

	rel2, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: id2, ToAssetID: id3, EdgeType: EdgeTypeConnectsTo, Weight: 1.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetRelationship(rel2.ID) })

	ranked, err := d.ComputeAssetBetweennessCentrality(context.Background(), 12, true)
	if err != nil {
		t.Fatalf("failed to compute betweenness from DB: %v", err)
	}

	var score2 float64
	for _, r := range ranked {
		if r.AssetID == id2 {
			score2 = r.Score
		}
	}
	if math.Abs(score2-1.0) > 1e-6 {
		t.Fatalf("expected node %d betweenness score 1.0, got %f", id2, score2)
	}
}

func TestFindAssetPath(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	suffix := time.Now().UnixNano()

	// Create 4 assets: supplier -> app -> enterprise, plus unrelated
	var idSupplier, idApp, idEnterprise, idUnrelated int64
	err := d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, fmt.Sprintf("path-test-supplier-%d.internal", suffix)).Scan(&idSupplier)
	if err != nil {
		t.Fatalf("inserting supplier asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, idSupplier) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, fmt.Sprintf("path-test-app-%d.internal", suffix)).Scan(&idApp)
	if err != nil {
		t.Fatalf("inserting app asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, idApp) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, fmt.Sprintf("path-test-enterprise-%d.internal", suffix)).Scan(&idEnterprise)
	if err != nil {
		t.Fatalf("inserting enterprise asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, idEnterprise) })

	err = d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, fmt.Sprintf("path-test-unrelated-%d.internal", suffix)).Scan(&idUnrelated)
	if err != nil {
		t.Fatalf("inserting unrelated asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, idUnrelated) })

	// Create path: supplier --builds--> app --publishes_to--> enterprise
	rel1, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: idSupplier, ToAssetID: idApp, EdgeType: EdgeTypeBuilds, Weight: 1.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetRelationship(rel1.ID) })

	rel2, err := d.CreateAssetRelationship(AssetRelationship{
		FromAssetID: idApp, ToAssetID: idEnterprise, EdgeType: EdgeTypePublishesTo, Weight: 1.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetRelationship(rel2.ID) })

	// Path of length 3 is returned
	path, err := d.FindAssetPath(idSupplier, idEnterprise)
	if err != nil {
		t.Fatalf("FindAssetPath failed: %v", err)
	}
	if len(path) != 3 {
		t.Fatalf("expected path length 3, got %d", len(path))
	}
	if path[0] != idSupplier || path[1] != idApp || path[2] != idEnterprise {
		t.Fatalf("path mismatch: got %v", path)
	}

	// Longer path than hop cap is empty (create a 15-hop chain)
	var chainIDs []int64
	for i := 0; i < 15; i++ {
		var id int64
		err := d.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, fmt.Sprintf("path-chain-%d-%d.internal", suffix, i)).Scan(&id)
		if err != nil {
			t.Fatalf("inserting chain asset %d: %v", i, err)
		}
		chainIDs = append(chainIDs, id)
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, id) })
	}
	for i := 0; i < 14; i++ {
		rel, err := d.CreateAssetRelationship(AssetRelationship{
			FromAssetID: chainIDs[i], ToAssetID: chainIDs[i+1], EdgeType: EdgeTypeTrusts, Weight: 1.0,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteAssetRelationship(rel.ID) })
	}
	// 15 hops exceeds DefaultMaxAttackHops (12)
	longPath, err := d.FindAssetPath(chainIDs[0], chainIDs[14])
	if err != nil {
		t.Fatalf("FindAssetPath for long chain failed: %v", err)
	}
	if len(longPath) != 0 {
		t.Fatalf("expected empty path for 15-hop chain (max 12), got length %d", len(longPath))
	}

	// No edge means empty, not an error
	noPath, err := d.FindAssetPath(idSupplier, idUnrelated)
	if err != nil {
		t.Fatalf("FindAssetPath for no-path failed: %v", err)
	}
	if len(noPath) != 0 {
		t.Fatalf("expected empty path for unrelated nodes, got %v", noPath)
	}
}

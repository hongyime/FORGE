package db

import "testing"

func TestProjectionWatermarksTrackGraphWritesAndRollback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("projection watermark", "keep graph projection current")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	initial, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if initial.Desired != 0 || initial.Committed != 0 || initial.State != "healthy" || initial.Reason != "" {
		t.Fatalf("initial projection=%+v, want zero healthy state", initial)
	}
	firstID, err := store.AddNode(KindFact, map[string]any{"summary": "first graph write"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if pending.Desired != 1 || pending.Committed != 0 {
		t.Fatalf("after graph write=%+v, want desired=1 committed=0", pending)
	}
	secondID, err := store.AddNode(KindFact, map[string]any{"summary": "second graph write"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "projection-anchor.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	if err := store.Link(firstID, RelProves, secondID); err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(secondID, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, secondID, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`, expID, firstID, RelProves, secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, secondID); err != nil {
		t.Fatal(err)
	}
	allMutations, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if allMutations.Desired != 7 || allMutations.Committed != 0 {
		t.Fatalf("after node, edge, and anchor mutations=%+v, want desired=7 committed=0", allMutations)
	}

	// A graph write that later rolls back must not leave a phantom desired mark.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES ($1, 'fact', '{}', 'confirmed')`, expID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	afterRollback, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if afterRollback != allMutations {
		t.Fatalf("rollback projection=%+v, want unchanged %+v", afterRollback, allMutations)
	}

	if changed, err := store.CommitProjection(allMutations.Desired); err != nil || !changed {
		t.Fatalf("commit projection: changed=%v err=%v", changed, err)
	}
	committed, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if committed.Desired != allMutations.Desired || committed.Committed != allMutations.Desired || committed.State != "healthy" {
		t.Fatalf("committed projection=%+v", committed)
	}
}

func TestProjectionWatermarksDegradeAndRecoverWithoutCommittingNewerGraph(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("projection degraded", "preserve pending graph changes")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "first"}, 1, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	first, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "newer"}, 1, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if changed, err := store.DegradeProjection(first.Desired, ProjectionReasonPlannerError); err != nil || !changed {
		t.Fatalf("degrade projection: changed=%v err=%v", changed, err)
	}
	degraded, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if degraded.State != "degraded" || degraded.Reason != ProjectionReasonPlannerError || degraded.Committed != 0 || degraded.Desired <= first.Desired {
		t.Fatalf("degraded projection=%+v, want pending newer graph", degraded)
	}

	if changed, err := store.CommitProjection(first.Desired); err != nil || !changed {
		t.Fatalf("commit old snapshot: changed=%v err=%v", changed, err)
	}
	recovered, err := store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != "healthy" || recovered.Reason != "" || recovered.Committed != first.Desired || recovered.Desired <= recovered.Committed {
		t.Fatalf("recovered projection=%+v, want healthy with newer graph pending", recovered)
	}
}

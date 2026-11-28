package db

import "testing"

// mustIntent / mustNode / mustLink are terse builders for the delete-cascade tests.
func mustIntent(t *testing.T, es *ExplorationStore, summary string) int64 {
	t.Helper()
	id, err := es.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustNode(t *testing.T, es *ExplorationStore, kind, summary string) int64 {
	t.Helper()
	id, err := es.AddNode(kind, map[string]any{"summary": summary}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustLink(t *testing.T, es *ExplorationStore, from int64, rel string, to int64) {
	t.Helper()
	if err := es.Link(from, rel, to); err != nil {
		t.Fatal(err)
	}
}

func gone(t *testing.T, es *ExplorationStore, id int64) bool {
	t.Helper()
	n, err := es.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	return n == nil
}

func TestSoftDeleteIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("soft delete", "\u5047\u5220\u9664")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intent := mustIntent(t, es, "\u5F85\u5220\u610F\u56FE")
	if err := es.SetIntentState(intent, "paused"); err != nil {
		t.Fatal(err)
	}
	summary, err := es.SoftDeleteIntent(intent, "\u65B9\u5411\u5224\u65AD\u9519\u8BEF")
	if err != nil {
		t.Fatal(err)
	}
	if summary != "\u5F85\u5220\u610F\u56FE" {
		t.Fatalf("summary=%q, want \u5F85\u5220\u610F\u56FE", summary)
	}
	n, err := es.GetNode(intent)
	if err != nil || n == nil {
		t.Fatalf("intent removed by soft delete: n=%+v err=%v", n, err)
	}
	if n.State != StateIntentDeleted || n.DeleteReason != "\u65B9\u5411\u5224\u65AD\u9519\u8BEF" {
		t.Fatalf("state=%q delete_reason=%q, want deleted/\u65B9\u5411\u5224\u65AD\u9519\u8BEF", n.State, n.DeleteReason)
	}

	openIntent := mustIntent(t, es, "\u5F85\u9886\u610F\u56FE")
	if _, err := es.SoftDeleteIntent(openIntent, "\u65B9\u5411\u4E0D\u9700\u8981\u4E86"); err != nil {
		t.Fatalf("soft delete open intent: %v", err)
	}
	if n, err := es.GetNode(openIntent); err != nil || n == nil || n.State != StateIntentDeleted {
		t.Fatalf("open intent not soft-deleted: n=%+v err=%v", n, err)
	}

	if _, err := es.SoftDeleteIntent(intent, "\u518D\u5220"); err == nil {
		t.Fatal("soft-deleting an already-deleted intent unexpectedly succeeded")
	}
}

func TestHardDeleteCascadesExclusiveDescendants(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard cascade", "\u7EA7\u8054\u5220\u9664")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intent1 := mustIntent(t, es, "\u6839\u610F\u56FE")
	fact1 := mustNode(t, es, KindFact, "\u4E8B\u5B9E1")
	mustLink(t, es, intent1, RelYields, fact1)
	intent2 := mustIntent(t, es, "\u884D\u751F\u610F\u56FE")
	mustLink(t, es, fact1, RelDerivedFrom, intent2)
	fact2 := mustNode(t, es, KindFact, "\u4E8B\u5B9E2")
	mustLink(t, es, intent2, RelYields, fact2)

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 2 || cleanup.Facts != 2 {
		t.Fatalf("cleanup=%+v, want 2 intents / 2 facts", cleanup)
	}
	for _, id := range []int64{intent1, fact1, intent2, fact2} {
		if !gone(t, es, id) {
			t.Fatalf("node %d survived cascade", id)
		}
	}
}

func TestHardDeletePreservesSharedAndGoal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard preserve", "\u4FDD\u7559\u5171\u4EAB/\u76EE\u6807")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goal, err := es.AddGoal(map[string]any{"text": "\u62FF\u4E0B\u540E\u53F0"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	intent1 := mustIntent(t, es, "\u5F85\u5220\u610F\u56FE")
	intentX := mustIntent(t, es, "\u65C1\u8DEF\u610F\u56FE")
	finding := mustNode(t, es, KindFinding, "\u6F0F\u6D1E")
	mustLink(t, es, intent1, RelYields, finding)
	mustLink(t, es, finding, RelProves, goal)
	shared := mustNode(t, es, KindFact, "\u5171\u4EAB\u4E8B\u5B9E")
	mustLink(t, es, intent1, RelYields, shared)
	mustLink(t, es, intentX, RelYields, shared)
	intent2 := mustIntent(t, es, "\u7531\u5171\u4EAB\u4E8B\u5B9E\u884D\u751F")
	mustLink(t, es, shared, RelDerivedFrom, intent2)

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}

	if cleanup.Intents != 1 || cleanup.Findings != 1 || cleanup.Facts != 0 {
		t.Fatalf("cleanup=%+v, want 1 intent / 1 finding / 0 fact", cleanup)
	}
	if !gone(t, es, intent1) || !gone(t, es, finding) {
		t.Fatal("intent1/finding should be removed")
	}
	for _, id := range []int64{goal, intentX, shared, intent2} {
		if gone(t, es, id) {
			t.Fatalf("node %d was wrongly cascaded", id)
		}
	}
}

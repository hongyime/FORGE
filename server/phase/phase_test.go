package phase

import (
	"strings"
	"testing"
)

type fakeStore struct {
	records map[int64]map[Phase]*Record
}

func newFakeStore() *fakeStore {
	return &fakeStore{records: map[int64]map[Phase]*Record{}}
}

func (f *fakeStore) Load(taskID int64) ([]*Record, error) {
	var out []*Record
	for _, r := range f.records[taskID] {
		cp := *r
		cp.Evidence = append([]string(nil), r.Evidence...)
		out = append(out, &cp)
	}
	return out, nil
}

func (f *fakeStore) Upsert(r *Record) error {
	m := f.records[r.TaskID]
	if m == nil {
		m = map[Phase]*Record{}
		f.records[r.TaskID] = m
	}
	cp := *r
	cp.Evidence = append([]string(nil), r.Evidence...)
	m[r.Phase] = &cp
	return nil
}

func mustAdvance(t *testing.T, e *Engine, taskID int64, to Phase, evidence ...string) {
	t.Helper()
	if err := e.Advance(taskID, to, evidence, ""); err != nil {
		t.Fatalf("advance to %s: %v", to, err)
	}
}

func TestCurrentStartsAtScope(t *testing.T) {
	e := NewEngine(newFakeStore())
	cur, err := e.Current(1)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Phase != PhaseScope || cur.Status != Pending {
		t.Fatalf("current = %s/%s, want scope/pending", cur.Phase, cur.Status)
	}
}

func TestCannotSkipPhase(t *testing.T) {
	e := NewEngine(newFakeStore())
	if err := e.Advance(1, PhaseVuln, nil, ""); err == nil {
		t.Fatal("advancing straight to vuln must fail")
	}
	if err := e.Advance(1, PhaseRecon, nil, ""); err == nil {
		t.Fatal("recon must fail while scope is not done")
	}
}

func TestCannotEnterWithoutLowerPhasesDone(t *testing.T) {
	records := []*Record{{TaskID: 1, Phase: PhaseScope, Status: Active}}
	ok, reason := CanEnter(records, PhaseRecon)
	if ok {
		t.Fatal("recon must not be enterable while scope is only active")
	}
	if reason == "" {
		t.Fatal("expected a rejection reason")
	}
}

func TestAdvanceMovesCurrentForward(t *testing.T) {
	e := NewEngine(newFakeStore())
	mustAdvance(t, e, 1, PhaseScope)

	cur, err := e.Current(1)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Phase != PhaseRecon || cur.Status != Pending {
		t.Fatalf("current = %s/%s, want recon/pending", cur.Phase, cur.Status)
	}

	mustAdvance(t, e, 1, PhaseRecon)
	cur, err = e.Current(1)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Phase != PhaseEnumerate {
		t.Fatalf("current phase = %s, want enumerate", cur.Phase)
	}
}

func TestBlockPreventsAdvance(t *testing.T) {
	e := NewEngine(newFakeStore())
	mustAdvance(t, e, 1, PhaseScope)

	if err := e.Block(1, "waiting for authorization"); err != nil {
		t.Fatal(err)
	}
	if err := e.Advance(1, PhaseVuln, nil, ""); err == nil {
		t.Fatal("advance past a blocked phase must fail")
	}

	cur, err := e.Current(1)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Phase != PhaseRecon || cur.Status != Blocked {
		t.Fatalf("current = %s/%s, want recon/blocked", cur.Phase, cur.Status)
	}

	if err := e.Advance(1, PhaseRecon, nil, "authorized"); err != nil {
		t.Fatalf("retrying the blocked phase should be allowed: %v", err)
	}
}

func TestSkipUnblocksNextPhase(t *testing.T) {
	e := NewEngine(newFakeStore())
	mustAdvance(t, e, 1, PhaseScope)

	if err := e.Block(1, "no service discovered"); err != nil {
		t.Fatal(err)
	}
	if err := e.Skip(1, "nothing to enumerate"); err != nil {
		t.Fatal(err)
	}

	cur, err := e.Current(1)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Phase != PhaseEnumerate || cur.Status != Pending {
		t.Fatalf("current = %s/%s, want enumerate/pending", cur.Phase, cur.Status)
	}

	if err := e.Advance(1, PhaseEnumerate, nil, ""); err != nil {
		t.Fatalf("advance after skip should succeed: %v", err)
	}
}

func TestEvidenceAppended(t *testing.T) {
	store := newFakeStore()
	e := NewEngine(store)

	if err := e.Advance(1, PhaseScope, []string{"roe-signed"}, "initial scope"); err != nil {
		t.Fatal(err)
	}
	if err := e.Advance(1, PhaseScope, []string{"scope-exported"}, ""); err != nil {
		t.Fatal(err)
	}

	recs, err := store.Load(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	got := recs[0]
	if got.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", got.Attempts)
	}
	want := []string{"roe-signed", "initial scope", "scope-exported"}
	if len(got.Evidence) != len(want) {
		t.Fatalf("evidence = %#v, want %#v", got.Evidence, want)
	}
	for i := range want {
		if got.Evidence[i] != want[i] {
			t.Fatalf("evidence[%d] = %q, want %q", i, got.Evidence[i], want[i])
		}
	}
}

func TestParseStringRoundTrip(t *testing.T) {
	for p := PhaseScope; p <= PhaseReport; p++ {
		got, err := Parse(p.String())
		if err != nil {
			t.Fatalf("parse %q: %v", p.String(), err)
		}
		if got != p {
			t.Fatalf("parse(%q) = %d, want %d", p.String(), got, p)
		}
	}
	if _, err := Parse("nonsense"); err == nil {
		t.Fatal("expected an error for an unknown phase")
	}
}

func TestPrerequisitesCoverEveryPhase(t *testing.T) {
	prereqs := Prerequisites()
	for p := PhaseScope; p <= PhaseReport; p++ {
		if len(prereqs[p]) == 0 {
			t.Fatalf("phase %s has no documented prerequisite", p)
		}
	}
}

func TestPrerequisitesMatchEnforcedGates(t *testing.T) {
	prereq := Prerequisites()
	for p := PhaseScope; p <= PhaseReport; p++ {
		if len(prereq[p]) == 0 {
			t.Fatalf("phase %s has no documented prerequisite", p)
		}
	}
	joined := func(p Phase) string { return strings.Join(prereq[p], " ") }
	for _, tc := range []struct {
		phase Phase
		want  []string
	}{
		{PhaseVuln, []string{"enumeration", "service", "web"}},
		{PhaseExploit, []string{"authorization", "candidate", "endpoint"}},
		{PhasePost, []string{"exploitation succeeded", "foothold"}},
		{PhaseReport, []string{"always proceeds", "zero findings"}},
	} {
		text := joined(tc.phase)
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s prerequisite %q missing %q", tc.phase, text, want)
			}
		}
	}
}

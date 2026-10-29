package agent

import "testing"

func TestDiminishingReturnsDisabledByDefault(t *testing.T) {
	for _, threshold := range []int{0, -1} {
		tracker := NewDiminishingReturns(threshold)
		if tracker.Enabled() {
			t.Fatalf("threshold %d: Enabled() = true, want false", threshold)
		}
		for i := 0; i < 10; i++ {
			if tracker.Observe(Progress{Facts: 1}) {
				t.Fatalf("threshold %d: fired while disabled", threshold)
			}
		}
	}
}

func TestDiminishingReturnsFiresAfterStaleThreshold(t *testing.T) {
	tracker := NewDiminishingReturns(2)
	base := Progress{Facts: 3, Findings: 1, Assets: 10}

	if tracker.Observe(base) {
		t.Fatal("first observation only seeds the baseline")
	}
	if tracker.Observe(base) {
		t.Fatal("first stale round must not fire at threshold 2")
	}
	if !tracker.Observe(base) {
		t.Fatal("second consecutive stale round must fire at threshold 2")
	}
}

func TestDiminishingReturnsAnyCounterResets(t *testing.T) {
	cases := []Progress{
		{Facts: 4, Findings: 1, Assets: 10},
		{Facts: 3, Findings: 2, Assets: 10},
		{Facts: 3, Findings: 1, Assets: 11},
	}
	for _, progressed := range cases {
		tracker := NewDiminishingReturns(2)
		tracker.Observe(Progress{Facts: 3, Findings: 1, Assets: 10})
		tracker.Observe(Progress{Facts: 3, Findings: 1, Assets: 10})
		if tracker.Observe(progressed) {
			t.Fatalf("progress %+v must reset the stale counter", progressed)
		}
		if tracker.Observe(progressed) {
			t.Fatalf("progress %+v: one stale round must not fire", progressed)
		}
		if !tracker.Observe(progressed) {
			t.Fatalf("progress %+v: second stale round must fire", progressed)
		}
	}
}

func TestDiminishingReturnsThresholdOneFiresOnFirstStaleRound(t *testing.T) {
	tracker := NewDiminishingReturns(1)
	tracker.Observe(Progress{Facts: 1})
	if !tracker.Observe(Progress{Facts: 1}) {
		t.Fatal("threshold 1 must fire on the first stale round")
	}
}

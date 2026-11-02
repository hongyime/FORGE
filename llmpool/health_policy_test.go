package llmpool

import (
	"testing"
	"time"
)

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	st := reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown=%v, want ~90s", d)
	}
	// Every later trip keeps the same fixed window instead of climbing the ladder.
	reg.Trip(1, "429", true)
	st = reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown=%v, want ~90s (fixed)", d)
	}
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := range 10 {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should stay closed for transient failures")
	}
	if !reg.Trip(1, "no credit", true) {
		t.Fatal("a hard failure must still trip immediately")
	}
	// Hard failures latch onto the longest rung (won't self-heal); see
	// TestHardFailureLatchesLongCooldown.
	longest := backoff[len(backoff)-1]
	if d := time.Until(reg.Get(1).OpenUntil); d < longest-time.Minute || d > longest+time.Second {
		t.Fatalf("cooldown=%v, want the longest rung (~%v)", d, longest)
	}
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the first ladder rung (~1min)", d)
	}
}

// A hard failure latches onto the longest ladder rung on its FIRST trip (it won't
// self-heal, so it sticks out of rotation), while a transient one starts at the
// gentle first rung. This is the "switch to the next provider and stick" behavior.
func TestHardFailureLatchesLongCooldown(t *testing.T) {
	longest := backoff[len(backoff)-1]
	first := backoff[0]

	hard := NewRegistry(nil, nil)
	if !hard.Trip(1, "no credit", true) {
		t.Fatal("hard failure should trip on the first call")
	}
	if d := time.Until(hard.Get(1).OpenUntil); d < longest-time.Minute || d > longest+time.Second {
		t.Fatalf("hard-trip cooldown=%v, want ~%v (longest rung)", d, longest)
	}

	soft := NewRegistry(nil, nil)
	for i := 0; i < softTripAfter; i++ {
		soft.Trip(2, "429", false)
	}
	if d := time.Until(soft.Get(2).OpenUntil); d < first-time.Second || d > first+time.Second {
		t.Fatalf("first soft-trip cooldown=%v, want ~%v (first rung)", d, first)
	}

	// A fixed operator override still wins for hard failures.
	fixed := NewRegistry(nil, nil)
	fixed.SetPolicy(0, 2*time.Minute)
	fixed.Trip(3, "bad key", true)
	if d := time.Until(fixed.Get(3).OpenUntil); d < 110*time.Second || d > 120*time.Second {
		t.Fatalf("hard-trip with override cooldown=%v, want ~2m", d)
	}
}

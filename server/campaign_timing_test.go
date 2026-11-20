package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCampaignStartJitterInRange(t *testing.T) {
	t.Setenv(campaignStartMinEnv, "10")
	t.Setenv(campaignStartMaxEnv, "30")
	min, max := campaignStartDelayBounds()
	if min != 10*time.Second || max != 30*time.Second {
		t.Fatalf("bounds = %v..%v, want 10s..30s", min, max)
	}
	for _, r := range []float64{0, 0.25, 0.5, 0.999} {
		timing := &campaignTiming{Rand: func() float64 { return r }}
		delay := timing.StartDelay()
		if delay < min || delay > max {
			t.Fatalf("rand=%v delay=%v outside %v..%v", r, delay, min, max)
		}
	}
}

func TestBurstPolicyPausesAdmission(t *testing.T) {
	t.Setenv(campaignBurstSizeEnv, "2")
	t.Setenv(campaignBurstPauseEnv, "180")
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	timing := &campaignTiming{Now: func() time.Time { return now }, Rand: func() float64 { return 0 }}
	if !timing.Admit(now) || !timing.Admit(now) {
		t.Fatal("the first two starts must be admitted")
	}
	if timing.Admit(now) {
		t.Fatal("the third start must pause admission")
	}
	now = now.Add(2 * time.Minute)
	if timing.Admit(now) {
		t.Fatal("admission resumed before the 3-minute pause elapsed")
	}
	now = now.Add(2 * time.Minute)
	if !timing.Admit(now) {
		t.Fatal("admission did not resume after the pause")
	}
}

func TestBurstPolicyConcurrentAdmissionDoesNotOvershoot(t *testing.T) {
	t.Setenv(campaignBurstSizeEnv, "2")
	t.Setenv(campaignBurstPauseEnv, "180")
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	timing := &campaignTiming{}
	var admitted atomic.Int32
	var group sync.WaitGroup
	for range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			if timing.Admit(now) {
				admitted.Add(1)
			}
		}()
	}
	group.Wait()
	if got := admitted.Load(); got != 2 {
		t.Fatalf("admitted %d concurrent starts, want 2", got)
	}
}

func TestBurstPolicyServerInitializationDoesNotOvershoot(t *testing.T) {
	t.Setenv(campaignBurstSizeEnv, "2")
	t.Setenv(campaignBurstPauseEnv, "180")
	s := &Server{}
	start := make(chan struct{})
	timings := make(chan *campaignTiming, 32)
	var admitted atomic.Int32
	var group sync.WaitGroup
	for range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			timing := s.campaignTimingState()
			timings <- timing
			if timing.Admit(timing.Now()) {
				admitted.Add(1)
			}
		}()
	}
	close(start)
	group.Wait()
	close(timings)

	var shared *campaignTiming
	for timing := range timings {
		if shared != nil && timing != shared {
			t.Fatal("concurrent first calls created different timing states")
		}
		shared = timing
	}
	if got := admitted.Load(); got != 2 {
		t.Fatalf("admitted %d concurrent starts, want 2", got)
	}
}

func TestRetryAfterOverridesJitter(t *testing.T) {
	t.Setenv(campaignStartMinEnv, "10")
	t.Setenv(campaignStartMaxEnv, "30")
	timing := &campaignTiming{Rand: func() float64 { return 0 }}
	if got := timing.StartDelayWithRetryAfter(15 * time.Minute); got != 15*time.Minute {
		t.Fatalf("delay = %v, want the Retry-After value", got)
	}
	if got := timing.StartDelayWithRetryAfter(0); got < 10*time.Second || got > 30*time.Second {
		t.Fatalf("delay without Retry-After = %v, want the jitter range", got)
	}
}

func TestNoWorkWindowBlocking(t *testing.T) {
	t.Setenv(campaignBurstSizeEnv, "2")
	earlyMorning := time.Date(2026, 11, 1, 3, 0, 0, 0, time.Local)
	timing := &campaignTiming{Now: func() time.Time { return earlyMorning }, Rand: func() float64 { return 0.5 }}
	if !timing.Admit(earlyMorning) {
		t.Fatal("admission at 03:00 local must not be blocked by a work window")
	}
	if !timing.Admit(earlyMorning) {
		t.Fatal("second admission at 03:00 local must also proceed")
	}
}

package server

import (
	"math/rand"
	"sync"
	"time"
)

// Campaign start timing: 24/7-friendly. There is deliberately NO work-window
// logic anywhere; admission is driven only by the burst policy and provider
// Retry-After values.
const (
	campaignStartMinEnv   = "FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN"
	campaignStartMaxEnv   = "FORGE_AUTOPILOT_START_DELAY_SECONDS_MAX"
	campaignBurstSizeEnv  = "FORGE_AUTOPILOT_BURST_SIZE"
	campaignBurstPauseEnv = "FORGE_AUTOPILOT_BURST_PAUSE_SECONDS"

	campaignStartMinDefault   = 10 * time.Second
	campaignStartMaxDefault   = 30 * time.Second
	campaignBurstSizeDefault  = 2
	campaignBurstPauseDefault = 3 * time.Minute
)

func campaignStartDelayBounds() (time.Duration, time.Duration) {
	cfg := campaignCfg()
	min := time.Duration(cfg.StartDelaySecondsMin) * time.Second
	max := time.Duration(cfg.StartDelaySecondsMax) * time.Second
	if max < min {
		max = min
	}
	return min, max
}

func campaignBurstSize() int {
	n := campaignCfg().BurstSize
	if n <= 0 {
		return campaignBurstSizeDefault
	}
	return n
}

func campaignBurstPause() time.Duration {
	seconds := campaignCfg().BurstPauseSeconds
	if seconds <= 0 {
		return campaignBurstPauseDefault
	}
	return time.Duration(seconds) * time.Second
}

// campaignTiming holds the desynchronisation + burst state. Now and Rand are
// injected so tests are deterministic.
type campaignTiming struct {
	mu         sync.Mutex
	Now        func() time.Time
	Rand       func() float64
	count      int
	pauseUntil time.Time
}

func newCampaignTiming() *campaignTiming {
	return &campaignTiming{Now: time.Now, Rand: rand.Float64}
}

// StartDelay samples U(min,max) between intake and engine start.
func (t *campaignTiming) StartDelay() time.Duration {
	min, max := campaignStartDelayBounds()
	if max <= min {
		return min
	}
	randFn := t.Rand
	if randFn == nil {
		randFn = rand.Float64
	}
	span := max - min
	return min + time.Duration(randFn()*float64(span))
}

// StartDelayWithRetryAfter lets a provider Retry-After always override the
// random jitter.
func (t *campaignTiming) StartDelayWithRetryAfter(retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	return t.StartDelay()
}

// Admit runs the burst policy: at most BurstSize starts, then a pause. It is
// clock-only; local time of day never blocks admission.
func (t *campaignTiming) Admit(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.pauseUntil.IsZero() && now.Before(t.pauseUntil) {
		return false
	}
	t.count++
	if t.count >= campaignBurstSize() {
		t.count = 0
		t.pauseUntil = now.Add(campaignBurstPause())
	}
	return true
}

func (s *Server) campaignTimingState() *campaignTiming {
	s.campaignTimingMu.Lock()
	defer s.campaignTimingMu.Unlock()
	if s.campaignTiming == nil {
		s.campaignTiming = newCampaignTiming()
	}
	return s.campaignTiming
}

// campaignAdmitStart applies the burst policy to one campaign start attempt.
func (s *Server) campaignAdmitStart() bool {
	if s == nil {
		return true
	}
	timing := s.campaignTimingState()
	return timing.Admit(timing.Now())
}

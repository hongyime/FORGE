package cli

import (
	"context"
	"sync"
	"time"
)

// rateLimiter bounds call starts per provider instance, mirroring
// llm.RateLimit semantics: per-second spacing plus a per-minute bank. The
// wait applies to first attempts only -- spawn retries never queue behind
// pacing.
type rateLimiter struct {
	mu     sync.Mutex
	last   time.Time
	minute []time.Time
	perSec float64
	perMin float64
}

func newRateLimiter(opts Options) *rateLimiter {
	return &rateLimiter{perSec: opts.RatePerSecond, perMin: opts.RatePerMinute}
}

// wait blocks until a call may start under both windows and reports ctx
// cancellation instead of pacing through it. No limits configured -> returns
// immediately.
func (l *rateLimiter) wait(ctx context.Context) error {
	if l == nil || (l.perSec <= 0 && l.perMin <= 0) {
		return ctx.Err()
	}
	for {
		l.mu.Lock()
		slot := l.nextSlot(time.Now())
		l.mu.Unlock()
		if slot.IsZero() {
			return ctx.Err()
		}
		t := time.NewTimer(time.Until(slot))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// nextSlot stamps one admission (caller holds mu) or returns the earliest
// backoff deadline; zero time means "admitted". The stamp happens only when
// both windows admit, so a blocked call never consumes either budget.
func (l *rateLimiter) nextSlot(now time.Time) time.Time {
	if l.perSec > 0 {
		need := time.Duration(float64(time.Second) / l.perSec)
		if w := l.last.Add(need).Sub(now); w > 0 {
			return now.Add(w)
		}
	}
	if cap := int(l.perMin); cap > 0 {
		cutoff := now.Add(-time.Minute)
		kept := l.minute[:0]
		for _, ts := range l.minute {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		l.minute = kept
		if len(l.minute) >= cap {
			if next := l.minute[0].Add(time.Minute); next.After(now) {
				return next
			}
		}
	}
	l.last = now
	l.minute = append(l.minute, now)
	return time.Time{}
}

package agent

import "forge/config"

// Progress is the cumulative work a planner round observes: facts, findings and
// assets. Any increase between rounds counts as new work.
type Progress struct {
	Facts    int
	Findings int
	Assets   int
}

// DiminishingReturns is a stop condition that fires after a configured number
// of consecutive rounds with no new fact, finding or asset. A threshold <= 0
// disables it, which is the default.
type DiminishingReturns struct {
	threshold int
	last      Progress
	stale     int
	started   bool
}

// NewDiminishingReturns builds a tracker for threshold stale rounds. Negative
// thresholds disable it.
func NewDiminishingReturns(threshold int) *DiminishingReturns {
	if threshold < 0 {
		threshold = 0
	}
	return &DiminishingReturns{threshold: threshold}
}

// NewConfiguredDiminishingReturns reads diminishing_returns_rounds from config.
func NewConfiguredDiminishingReturns() *DiminishingReturns {
	return NewDiminishingReturns(config.DiminishingReturnsRounds())
}

// Enabled reports whether the threshold is set.
func (d *DiminishingReturns) Enabled() bool {
	return d != nil && d.threshold > 0
}

// Observe records one round's counters and reports whether the run has reached
// the stale-round threshold. The first observation only seeds the baseline.
func (d *DiminishingReturns) Observe(p Progress) bool {
	if !d.Enabled() {
		return false
	}
	if !d.started {
		d.last = p
		d.started = true
		return false
	}
	if p.Facts > d.last.Facts || p.Findings > d.last.Findings || p.Assets > d.last.Assets {
		d.stale = 0
	} else {
		d.stale++
	}
	d.last = p
	return d.stale >= d.threshold
}

// Package behavior implements FORGE's default-on human-emulation pacing
// profile. Every recipe step or tool invocation consults a Profile so traffic
// looks like a person working a target rather than a bot: dwell/think/type
// delays with jitter, a local-time work-hours window, bounded concurrency,
// inter-host pauses, and port/target order randomisation.
//
// The profile has no off switch. Only its thresholds are configurable, and a
// zero-valued Config still yields conservative, human-like pacing.
package behavior

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// DelayClass selects which delay family a step samples.
type DelayClass int

const (
	// Dwell is the pause before reading a result or starting a routine step.
	Dwell DelayClass = iota
	// Think is the longer pause before a complex or multi-step action.
	Think
	// Type simulates the keystroke burst before submitting input.
	Type
)

// Built-in defaults. They are conservative and human-like: sub-second to
// low-second dwell/think pauses, a 09:00-18:00 local activity window, a small
// concurrency bound, and a non-zero inter-host pause.
const (
	DefaultDwellMin = 400 * time.Millisecond
	DefaultDwellMax = 1800 * time.Millisecond
	DefaultThinkMin = 900 * time.Millisecond
	DefaultThinkMax = 3500 * time.Millisecond
	DefaultTypeMin  = 120 * time.Millisecond
	DefaultTypeMax  = 650 * time.Millisecond

	DefaultInterHostPauseMin = 3 * time.Second
	DefaultInterHostPauseMax = 10 * time.Second

	DefaultWorkHoursStart = 9
	DefaultWorkHoursEnd   = 18

	// DefaultMaxConcurrency keeps parallel target work at a level a human
	// operator could plausibly sustain (two hands, two terminals).
	DefaultMaxConcurrency = 2
)

// Thresholds is the operator-tunable subset of the profile, expressed in
// milliseconds so it maps directly onto JSON config. An absent or non-positive
// field falls back to the built-in default; hours are pointers because 0 is a
// valid hour.
type Thresholds struct {
	DwellMinMS int `json:"dwell_min_ms"`
	DwellMaxMS int `json:"dwell_max_ms"`
	ThinkMinMS int `json:"think_min_ms"`
	ThinkMaxMS int `json:"think_max_ms"`
	TypeMinMS  int `json:"type_min_ms"`
	TypeMaxMS  int `json:"type_max_ms"`

	InterHostPauseMinMS int `json:"inter_host_pause_min_ms"`
	InterHostPauseMaxMS int `json:"inter_host_pause_max_ms"`

	WorkHoursStart *int `json:"work_hours_start"`
	WorkHoursEnd   *int `json:"work_hours_end"`

	MaxConcurrency int `json:"max_concurrency"`
}

// Config is the resolved profile config. It is what Profile samples from.
type Config struct {
	DwellMin, DwellMax time.Duration
	ThinkMin, ThinkMax time.Duration
	TypeMin, TypeMax   time.Duration

	InterHostMin, InterHostMax time.Duration

	WorkHoursStart, WorkHoursEnd int
	MaxConcurrency               int
}

// DefaultConfig returns the built-in pacing config.
func DefaultConfig() Config {
	return Config{
		DwellMin: DefaultDwellMin,
		DwellMax: DefaultDwellMax,
		ThinkMin: DefaultThinkMin,
		ThinkMax: DefaultThinkMax,
		TypeMin:  DefaultTypeMin,
		TypeMax:  DefaultTypeMax,

		InterHostMin: DefaultInterHostPauseMin,
		InterHostMax: DefaultInterHostPauseMax,

		WorkHoursStart: DefaultWorkHoursStart,
		WorkHoursEnd:   DefaultWorkHoursEnd,
		MaxConcurrency: DefaultMaxConcurrency,
	}
}

// Config resolves the thresholds over the built-in defaults, then normalizes the
// result so no invalid value can reach the sampler.
func (t Thresholds) Config() Config {
	c := DefaultConfig()
	if t.DwellMinMS > 0 {
		c.DwellMin = millis(t.DwellMinMS)
	}
	if t.DwellMaxMS > 0 {
		c.DwellMax = millis(t.DwellMaxMS)
	}
	if t.ThinkMinMS > 0 {
		c.ThinkMin = millis(t.ThinkMinMS)
	}
	if t.ThinkMaxMS > 0 {
		c.ThinkMax = millis(t.ThinkMaxMS)
	}
	if t.TypeMinMS > 0 {
		c.TypeMin = millis(t.TypeMinMS)
	}
	if t.TypeMaxMS > 0 {
		c.TypeMax = millis(t.TypeMaxMS)
	}
	if t.InterHostPauseMinMS > 0 {
		c.InterHostMin = millis(t.InterHostPauseMinMS)
	}
	if t.InterHostPauseMaxMS > 0 {
		c.InterHostMax = millis(t.InterHostPauseMaxMS)
	}
	if t.WorkHoursStart != nil {
		c.WorkHoursStart = *t.WorkHoursStart
	}
	if t.WorkHoursEnd != nil {
		c.WorkHoursEnd = *t.WorkHoursEnd
	}
	if t.MaxConcurrency > 0 {
		c.MaxConcurrency = t.MaxConcurrency
	}
	return c.normalized()
}

func (c Config) normalized() Config {
	d := DefaultConfig()
	c.DwellMin = positiveOr(c.DwellMin, d.DwellMin)
	c.DwellMax = positiveOr(c.DwellMax, d.DwellMax)
	c.ThinkMin = positiveOr(c.ThinkMin, d.ThinkMin)
	c.ThinkMax = positiveOr(c.ThinkMax, d.ThinkMax)
	c.TypeMin = positiveOr(c.TypeMin, d.TypeMin)
	c.TypeMax = positiveOr(c.TypeMax, d.TypeMax)
	c.InterHostMin = positiveOr(c.InterHostMin, d.InterHostMin)
	c.InterHostMax = positiveOr(c.InterHostMax, d.InterHostMax)

	c.DwellMax = atLeast(c.DwellMax, c.DwellMin)
	c.ThinkMax = atLeast(c.ThinkMax, c.ThinkMin)
	c.TypeMax = atLeast(c.TypeMax, c.TypeMin)
	c.InterHostMax = atLeast(c.InterHostMax, c.InterHostMin)

	// A zero-valued Config cannot express a 00:00-00:00 window, so treat an
	// all-zero hours pair as "unset" and keep the built-in work-hours defaults.
	if c.WorkHoursStart == 0 && c.WorkHoursEnd == 0 {
		c.WorkHoursStart, c.WorkHoursEnd = d.WorkHoursStart, d.WorkHoursEnd
	}
	if c.WorkHoursStart < 0 || c.WorkHoursStart > 23 {
		c.WorkHoursStart = d.WorkHoursStart
	}
	if c.WorkHoursEnd < 0 || c.WorkHoursEnd > 23 {
		c.WorkHoursEnd = d.WorkHoursEnd
	}
	if c.MaxConcurrency <= 0 {
		c.MaxConcurrency = d.MaxConcurrency
	}
	return c
}

func millis(n int) time.Duration { return time.Duration(n) * time.Millisecond }

func positiveOr(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func atLeast(v, min time.Duration) time.Duration {
	if v < min {
		return min
	}
	return v
}

// Options builds a Profile. Seed, Now and Sleep are injectable so tests are
// deterministic and never spend wall-clock time.
type Options struct {
	Config Config
	// Seed seeds the delay/order RNG. The same seed and call sequence yield the
	// same samples.
	Seed int64
	// Now supplies the clock used for the work-hours window. nil means time.Now.
	Now func() time.Time
	// Sleep performs a delay. nil means a context-aware timer. Tests inject a
	// recorder so no real time passes.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Profile is one engagement's pacing state. It is safe for concurrent use.
type Profile struct {
	cfg   Config
	rng   *rand.Rand
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	slots chan struct{}

	mu sync.Mutex // guards rng
}

// New builds a profile. A zero-valued Options yields the built-in defaults with
// deterministic defaults for the clock and sleeper.
func New(opts Options) *Profile {
	cfg := opts.Config.normalized()
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	return &Profile{
		cfg:   cfg,
		rng:   rand.New(rand.NewSource(opts.Seed)),
		now:   now,
		sleep: sleep,
		slots: make(chan struct{}, cfg.MaxConcurrency),
	}
}

// MaxConcurrency is the number of target operations that may run at once.
func (p *Profile) MaxConcurrency() int { return p.cfg.MaxConcurrency }

// InWorkHours reports whether t, converted to the host's local zone, falls inside
// the configured activity window. Start is inclusive and end exclusive. A window
// whose start is later than its end crosses midnight (22 -> 6). Equal start and
// end means activity is allowed all day.
func (p *Profile) InWorkHours(t time.Time) bool {
	s, e := p.cfg.WorkHoursStart, p.cfg.WorkHoursEnd
	if s == e {
		return true
	}
	h := t.In(time.Local).Hour()
	if s < e {
		return h >= s && h < e
	}
	return h >= s || h < e
}

// Delay samples a pause for the given class, uniformly within its jitter bounds.
func (p *Profile) Delay(class DelayClass) time.Duration {
	switch class {
	case Dwell:
		return p.sample(p.cfg.DwellMin, p.cfg.DwellMax)
	case Think:
		return p.sample(p.cfg.ThinkMin, p.cfg.ThinkMax)
	case Type:
		return p.sample(p.cfg.TypeMin, p.cfg.TypeMax)
	default:
		return p.sample(p.cfg.DwellMin, p.cfg.DwellMax)
	}
}

// InterHostPause samples the pause taken before touching a different host.
func (p *Profile) InterHostPause() time.Duration {
	return p.sample(p.cfg.InterHostMin, p.cfg.InterHostMax)
}

// Wait sleeps for a sampled delay of the given class, returning early when ctx is
// done. The sampled duration is returned for logging.
func (p *Profile) Wait(ctx context.Context, class DelayClass) (time.Duration, error) {
	d := p.Delay(class)
	if err := p.sleep(ctx, d); err != nil {
		return d, err
	}
	return d, nil
}

// BeforeInvocation paces one tool or recipe step. Outside the work-hours window
// the dwell is extended by an inter-host pause, so an autonomous run emits
// sparse, admin-like activity instead of a dense off-hours burst. It never
// blocks until the window opens: stalling a long engagement for hours would
// break autonomy, and there is no approval gate to consult.
func (p *Profile) BeforeInvocation(ctx context.Context) (time.Duration, error) {
	d := p.Delay(Dwell)
	if !p.InWorkHours(p.now()) {
		d += p.InterHostPause()
	}
	if err := p.sleep(ctx, d); err != nil {
		return d, err
	}
	return d, nil
}

// Acquire takes a concurrency slot, blocking until one is free or ctx is done.
// The returned release function must be called exactly once.
func (p *Profile) Acquire(ctx context.Context) (release func(), err error) {
	select {
	case p.slots <- struct{}{}:
		return func() { <-p.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ShufflePorts returns a new slice with the ports in randomised order; the input
// is not modified. Randomised order defeats sequential-scan signatures.
func (p *Profile) ShufflePorts(ports []int) []int {
	out := append([]int(nil), ports...)
	p.shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// ShuffleStrings returns a new slice with the items (target hosts, paths, ...) in
// randomised order; the input is not modified.
func (p *Profile) ShuffleStrings(items []string) []string {
	out := append([]string(nil), items...)
	p.shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func (p *Profile) sample(lo, hi time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(p.rng.Int63n(int64(hi-lo)+1))
}

func (p *Profile) shuffle(n int, swap func(i, j int)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rng.Shuffle(n, swap)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

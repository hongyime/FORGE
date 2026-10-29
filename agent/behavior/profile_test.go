package behavior

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"
)

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func noSleep(context.Context, time.Duration) error { return nil }

func TestDelayWithinJitterBounds(t *testing.T) {
	cases := []struct {
		name  string
		cfg   Config
		class DelayClass
		lo    time.Duration
		hi    time.Duration
	}{
		{"dwell-defaults", Config{}, Dwell, DefaultDwellMin, DefaultDwellMax},
		{"think-defaults", Config{}, Think, DefaultThinkMin, DefaultThinkMax},
		{"type-defaults", Config{}, Type, DefaultTypeMin, DefaultTypeMax},
		{"dwell-custom", Config{DwellMin: 250 * time.Millisecond, DwellMax: 900 * time.Millisecond}, Dwell, 250 * time.Millisecond, 900 * time.Millisecond},
		{"think-narrow", Config{ThinkMin: 2 * time.Second, ThinkMax: 2 * time.Second}, Think, 2 * time.Second, 2 * time.Second},
		{"type-max-below-min-clamped", Config{TypeMin: 800 * time.Millisecond, TypeMax: 100 * time.Millisecond}, Type, 800 * time.Millisecond, 800 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := New(Options{Config: tc.cfg, Seed: 1})
			for i := 0; i < 500; i++ {
				d := p.Delay(tc.class)
				if d < tc.lo || d > tc.hi {
					t.Fatalf("sample %d = %s, want within [%s, %s]", i, d, tc.lo, tc.hi)
				}
			}
		})
	}
}

func TestDelayNonNegativeWhenConfigIsZero(t *testing.T) {
	p := New(Options{})
	for _, class := range []DelayClass{Dwell, Think, Type} {
		if d := p.Delay(class); d < 0 {
			t.Fatalf("class %d sampled negative duration %s", class, d)
		}
	}
}

func TestWorkHoursWindow(t *testing.T) {
	at := func(hour, minute int) time.Time {
		return time.Date(2026, time.January, 5, hour, minute, 0, 0, time.Local)
	}
	hours := func(start, end int) Config {
		return Config{WorkHoursStart: start, WorkHoursEnd: end}
	}
	cases := []struct {
		name   string
		cfg    Config
		when   time.Time
		inside bool
	}{
		{"before-start", hours(9, 18), at(8, 59), false},
		{"start-inclusive", hours(9, 18), at(9, 0), true},
		{"midday", hours(9, 18), at(12, 0), true},
		{"before-end", hours(9, 18), at(17, 59), true},
		{"end-exclusive", hours(9, 18), at(18, 0), false},
		{"late-evening", hours(9, 18), at(23, 0), false},

		{"overnight-before", hours(22, 6), at(21, 59), false},
		{"overnight-start", hours(22, 6), at(22, 0), true},
		{"overnight-late", hours(22, 6), at(23, 30), true},
		{"overnight-midnight", hours(22, 6), at(0, 0), true},
		{"overnight-before-end", hours(22, 6), at(5, 59), true},
		{"overnight-end", hours(22, 6), at(6, 0), false},
		{"overnight-midday", hours(22, 6), at(12, 0), false},

		{"equal-window-always-open", hours(9, 9), at(3, 0), true},
		{"zero-hours-uses-default", Config{WorkHoursStart: 0, WorkHoursEnd: 0}, at(3, 0), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := New(Options{Config: tc.cfg})
			if got := p.InWorkHours(tc.when); got != tc.inside {
				t.Fatalf("InWorkHours(%s) = %v, want %v", tc.when.Format("15:04"), got, tc.inside)
			}
		})
	}
}

func TestDefaultProfileIsHumanPaced(t *testing.T) {
	p := New(Options{})
	if got, want := p.MaxConcurrency(), DefaultMaxConcurrency; got != want {
		t.Fatalf("MaxConcurrency = %d, want %d", got, want)
	}
	if d := p.InterHostPause(); d <= 0 {
		t.Fatalf("InterHostPause = %s, want a non-zero pause", d)
	}
	if d := p.Delay(Dwell); d < DefaultDwellMin || d > DefaultDwellMax {
		t.Fatalf("dwell = %s, want within [%s, %s]", d, DefaultDwellMin, DefaultDwellMax)
	}
	// 10:00 local is inside the default 09:00-18:00 window.
	if !p.InWorkHours(time.Date(2026, time.January, 5, 10, 0, 0, 0, time.Local)) {
		t.Fatal("default profile should be active at 10:00 local")
	}
}

func TestSeededDeterminism(t *testing.T) {
	now := fixedClock(time.Date(2026, time.January, 5, 10, 0, 0, 0, time.Local))
	mk := func() *Profile {
		return New(Options{Seed: 42, Now: now, Sleep: noSleep})
	}
	a, b := mk(), mk()
	for i := 0; i < 100; i++ {
		for _, class := range []DelayClass{Dwell, Think, Type} {
			if da, db := a.Delay(class), b.Delay(class); da != db {
				t.Fatalf("sample %d class %d: %s != %s for the same seed", i, class, da, db)
			}
		}
		if pa, pb := a.InterHostPause(), b.InterHostPause(); pa != pb {
			t.Fatalf("sample %d inter-host: %s != %s for the same seed", i, pa, pb)
		}
	}
	ports := []int{22, 80, 443, 8080}
	if got, want := a.ShufflePorts(ports), b.ShufflePorts(ports); !reflect.DeepEqual(got, want) {
		t.Fatalf("shuffle for the same seed differs: %v != %v", got, want)
	}
}

func TestConcurrencyBound(t *testing.T) {
	p := New(Options{Config: Config{MaxConcurrency: 2}})
	ctx := context.Background()
	if got, want := p.MaxConcurrency(), 2; got != want {
		t.Fatalf("MaxConcurrency = %d, want %d", got, want)
	}
	release1, err := p.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	release2, err := p.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	if got := len(p.slots); got != 2 {
		t.Fatalf("held slots = %d, want 2", got)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Acquire(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire past bound err = %v, want context.Canceled", err)
	}
	if got := len(p.slots); got != 2 {
		t.Fatalf("held slots after refused acquire = %d, want 2", got)
	}
	release1()
	release2()
	release3, err := p.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	release3()
	if got := len(p.slots); got != 0 {
		t.Fatalf("held slots after releasing all = %d, want 0", got)
	}
}

func TestInterHostPauseBounds(t *testing.T) {
	p := New(Options{
		Config: Config{InterHostMin: 1500 * time.Millisecond, InterHostMax: 2500 * time.Millisecond},
		Seed:   3,
	})
	for i := 0; i < 500; i++ {
		d := p.InterHostPause()
		if d < 1500*time.Millisecond || d > 2500*time.Millisecond {
			t.Fatalf("sample %d = %s, want within [1.5s, 2.5s]", i, d)
		}
	}
}

func TestShufflePortsIsPermutation(t *testing.T) {
	in := []int{22, 80, 443, 3306, 8080}
	original := append([]int(nil), in...)
	nonIdentity := false
	for seed := int64(0); seed < 16; seed++ {
		p := New(Options{Seed: seed})
		out := p.ShufflePorts(in)
		if len(out) != len(in) {
			t.Fatalf("seed %d: output length %d, want %d", seed, len(out), len(in))
		}
		got, want := append([]int(nil), out...), append([]int(nil), in...)
		sort.Ints(got)
		sort.Ints(want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d: %v is not a permutation of %v", seed, out, in)
		}
		if !reflect.DeepEqual(out, in) {
			nonIdentity = true
		}
	}
	if !nonIdentity {
		t.Fatal("no seed produced a non-identity permutation for 5 ports")
	}
	if !reflect.DeepEqual(in, original) {
		t.Fatalf("ShufflePorts mutated its input: %v", in)
	}
}

func TestShuffleStringsIsPermutation(t *testing.T) {
	in := []string{"a.example", "b.example", "c.example"}
	original := append([]string(nil), in...)
	p := New(Options{Seed: 7})
	out := p.ShuffleStrings(in)
	got, want := append([]string(nil), out...), append([]string(nil), in...)
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v is not a permutation of %v", out, in)
	}
	if !reflect.DeepEqual(in, original) {
		t.Fatalf("ShuffleStrings mutated its input: %v", in)
	}
}

func TestBeforeInvocationAppliesPacing(t *testing.T) {
	inWindow := time.Date(2026, time.January, 5, 10, 0, 0, 0, time.Local)
	outside := time.Date(2026, time.January, 5, 2, 0, 0, 0, time.Local)

	build := func(now time.Time) (*Profile, *[]time.Duration) {
		var slept []time.Duration
		p := New(Options{
			Seed:  11,
			Now:   fixedClock(now),
			Sleep: func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil },
		})
		return p, &slept
	}

	pIn, sleptIn := build(inWindow)
	dIn, err := pIn.BeforeInvocation(context.Background())
	if err != nil {
		t.Fatalf("in-hours pace: %v", err)
	}
	if dIn < DefaultDwellMin || dIn > DefaultDwellMax {
		t.Fatalf("in-hours pause = %s, want a dwell within [%s, %s]", dIn, DefaultDwellMin, DefaultDwellMax)
	}
	if len(*sleptIn) != 1 || (*sleptIn)[0] != dIn {
		t.Fatalf("slept = %v, want exactly [%s]", *sleptIn, dIn)
	}

	pOut, sleptOut := build(outside)
	dOut, err := pOut.BeforeInvocation(context.Background())
	if err != nil {
		t.Fatalf("off-hours pace: %v", err)
	}
	// Same seed: the first draw is the same dwell, then an inter-host pause is added.
	if dOut < dIn+DefaultInterHostPauseMin {
		t.Fatalf("off-hours pause = %s, want at least dwell %s + inter-host min %s", dOut, dIn, DefaultInterHostPauseMin)
	}
	if len(*sleptOut) != 1 || (*sleptOut)[0] != dOut {
		t.Fatalf("slept = %v, want exactly [%s]", *sleptOut, dOut)
	}
}

func TestWaitHonoursCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := New(Options{Seed: 1})
	if _, err := p.Wait(ctx, Dwell); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait err = %v, want context.Canceled", err)
	}
	if _, err := p.BeforeInvocation(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("BeforeInvocation err = %v, want context.Canceled", err)
	}
}

func TestThresholdsResolveDefaultsAndClamp(t *testing.T) {
	zero := Thresholds{}
	if got, want := zero.Config(), DefaultConfig(); got != want {
		t.Fatalf("zero thresholds = %+v, want defaults %+v", got, want)
	}

	start, end := 22, 6
	th := Thresholds{
		DwellMinMS: 2000, DwellMaxMS: 1000, // max below min must clamp
		ThinkMinMS: -5, ThinkMaxMS: -1, // negatives ignored
		WorkHoursStart: &start, WorkHoursEnd: &end,
		MaxConcurrency: 5,
	}
	cfg := th.Config()
	if cfg.DwellMin != 2000*time.Millisecond || cfg.DwellMax != 2000*time.Millisecond {
		t.Fatalf("dwell = [%s, %s], want [2s, 2s]", cfg.DwellMin, cfg.DwellMax)
	}
	if cfg.ThinkMin != DefaultThinkMin || cfg.ThinkMax != DefaultThinkMax {
		t.Fatalf("think = [%s, %s], want defaults", cfg.ThinkMin, cfg.ThinkMax)
	}
	if cfg.WorkHoursStart != 22 || cfg.WorkHoursEnd != 6 {
		t.Fatalf("hours = [%d, %d], want [22, 6]", cfg.WorkHoursStart, cfg.WorkHoursEnd)
	}
	if cfg.MaxConcurrency != 5 {
		t.Fatalf("MaxConcurrency = %d, want 5", cfg.MaxConcurrency)
	}
}

// TestProfileSample is the manual-QA view: run with -run TestProfileSample -v to
// see one seeded profile's pacing values.
func TestProfileSample(t *testing.T) {
	now := time.Date(2026, time.October, 30, 10, 30, 0, 0, time.Local)
	p := New(Options{Seed: 20261030, Now: fixedClock(now)})
	t.Logf("work-hours window: [%02d:00, %02d:00) local; in window now: %v",
		DefaultWorkHoursStart, DefaultWorkHoursEnd, p.InWorkHours(now))
	t.Logf("max concurrency: %d", p.MaxConcurrency())
	for i := 0; i < 5; i++ {
		t.Logf("sample %d: dwell=%s think=%s type=%s",
			i+1, p.Delay(Dwell).Round(time.Millisecond), p.Delay(Think).Round(time.Millisecond), p.Delay(Type).Round(time.Millisecond))
	}
	t.Logf("inter-host pause: %s", p.InterHostPause().Round(time.Millisecond))
	ports := []int{21, 22, 80, 443, 3306, 8080}
	t.Logf("ports: in=%v out=%v", ports, p.ShufflePorts(ports))
}

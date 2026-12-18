package cli

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestModelCooldown(t *testing.T) {
	for _, tc := range []struct {
		failures   int
		retryAfter time.Duration
		want       time.Duration
	}{
		{0, 0, 30 * time.Second},
		{1, 0, time.Minute},
		{2, 0, 2 * time.Minute},
		{6, 0, ModelCooldownMax},
		{99, 0, ModelCooldownMax},
		{-1, 0, 30 * time.Second},
		{0, 10 * time.Second, 10 * time.Second},
		{3, time.Hour, ModelCooldownMax},
	} {
		if got := ModelCooldown(tc.failures, tc.retryAfter); got != tc.want {
			t.Errorf("ModelCooldown(%d, %s) = %s, want %s", tc.failures, tc.retryAfter, got, tc.want)
		}
	}
}

type fakeModelPool struct {
	mu           sync.Mutex
	exhausted    bool
	model        string
	acquired     int
	released     int
	lastClass    string
	lastCooldown time.Duration
}

func (f *fakeModelPool) AcquireModel(_ context.Context, instanceKey, owner string, _ time.Duration) (ModelLease, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acquired++
	if f.exhausted {
		return ModelLease{}, false, ErrModelPoolExhausted
	}
	if f.model == "" {
		return ModelLease{}, false, nil
	}
	return ModelLease{InstanceKey: instanceKey, Model: f.model, Owner: owner, Token: 1, Failures: 2}, true, nil
}

func (f *fakeModelPool) ReleaseModel(_ context.Context, _ ModelLease, class string, cooldown time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released++
	f.lastClass, f.lastCooldown = class, cooldown
	return nil
}

func TestTextPoolRotatesToLeasedModel(t *testing.T) {
	opts := textOpts(t, "opencode", "configured-model")
	pool := &fakeModelPool{model: "fake-ok"}
	opts.ModelPool, opts.InstanceKey = pool, "instance-1"
	p, err := NewText(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), textReq()); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if pool.acquired != 1 || pool.released != 1 || pool.lastClass != "" || pool.lastCooldown != 0 {
		t.Fatalf("pool = %+v", pool)
	}
	turns := strings.Join(readLog(t, opts.CodexHome, fakeTurnLog), "\n")
	if !strings.Contains(turns, "-m fake-ok") || strings.Contains(turns, "configured-model") {
		t.Fatalf("turn argv = %q, want the leased model", turns)
	}
}

func TestTextPoolCoolsModelOnQuota(t *testing.T) {
	opts := textOpts(t, "opencode", "configured-model")
	pool := &fakeModelPool{model: "fake-quota"}
	opts.ModelPool, opts.InstanceKey = pool, "instance-1"
	p, err := NewText(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), textReq()); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("err = %v, want ErrQuotaExhausted", err)
	}
	if pool.released != 1 || pool.lastClass != "quota" || pool.lastCooldown != 2*time.Minute {
		t.Fatalf("pool = %+v (failures=2 -> 30s<<2)", pool)
	}
}

func TestTextPoolExhaustedIsQuota(t *testing.T) {
	opts := textOpts(t, "opencode", "configured-model")
	opts.ModelPool, opts.InstanceKey = &fakeModelPool{exhausted: true}, "instance-1"
	p, err := NewText(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), textReq()); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("err = %v, want ErrQuotaExhausted", err)
	}
	if turns := readLog(t, opts.CodexHome, fakeTurnLog); len(turns) != 0 {
		t.Fatalf("an exhausted pool must not run a turn: %v", turns)
	}
}

func TestTextPoolWithoutLeaseKeepsConfiguredModel(t *testing.T) {
	opts := textOpts(t, "opencode", "fake-ok")
	pool := &fakeModelPool{}
	opts.ModelPool, opts.InstanceKey = pool, "instance-1"
	p, err := NewText(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), textReq()); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if pool.acquired != 1 || pool.released != 0 {
		t.Fatalf("pool = %+v", pool)
	}
}

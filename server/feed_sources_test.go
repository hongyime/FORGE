package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestFeedSourcesLoopRunsAllSourcesWhenEnabled(t *testing.T) {
	t.Setenv(campaignEnabledEnv, "1")
	var calls []string
	s := &Server{}
	s.feedSourceRunnersOverride = []feedSourceRunner{
		{Name: "one", Run: func(context.Context, int64) (int, int, int, error) { calls = append(calls, "one"); return 0, 0, 0, nil }},
		{Name: "two", Run: func(context.Context, int64) (int, int, int, error) {
			calls = append(calls, "two")
			return 0, 0, 0, errors.New("source two failed")
		}},
		{Name: "three", Run: func(context.Context, int64) (int, int, int, error) {
			calls = append(calls, "three")
			return 0, 0, 0, nil
		}},
	}

	n := s.feedSourcesTick(context.Background())
	if n != 3 {
		t.Fatalf("runners = %d, want 3", n)
	}
	want := []string{"one", "two", "three"}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v (one failure must not stop the rest)", calls, want)
	}
}

func TestFeedSourcesLoopSkipsWhenCampaignDisabled(t *testing.T) {
	t.Setenv(campaignEnabledEnv, "0")
	called := 0
	s := &Server{}
	s.feedSourceRunnersOverride = []feedSourceRunner{
		{Name: "one", Run: func(context.Context, int64) (int, int, int, error) { called++; return 0, 0, 0, nil }},
		{Name: "two", Run: func(context.Context, int64) (int, int, int, error) { called++; return 0, 0, 0, nil }},
	}
	if n := s.feedSourcesTick(context.Background()); n != 0 {
		t.Fatalf("runners = %d, want 0 while the campaign is off", n)
	}
	if called != 0 {
		t.Fatalf("calls = %d, want none", called)
	}
}

func TestFeedSourceRunnersExcludeSelfscan(t *testing.T) {
	s := &Server{}
	for _, r := range s.feedSourceRunners() {
		if r.Name == "selfscan-cidr" {
			t.Fatal("selfscan-cidr must run in its own loop, not the daily pass")
		}
	}
}

func TestSelfscanInterval_EnvOverride(t *testing.T) {
	t.Setenv(selfscanIntervalEnv, "15")
	if got := selfscanInterval(); got != 15*time.Minute {
		t.Fatalf("interval = %v, want 15m", got)
	}
	for _, bad := range []string{"", "bogus", "0", "-5"} {
		t.Setenv(selfscanIntervalEnv, bad)
		if got := selfscanInterval(); got != 60*time.Minute {
			t.Fatalf("interval(%q) = %v, want default 60m", bad, got)
		}
	}
}

func TestSelfscanTickSkipsWhenCampaignDisabled(t *testing.T) {
	t.Setenv(campaignEnabledEnv, "0")
	s := &Server{}
	if n := s.selfscanTick(context.Background()); n != 0 {
		t.Fatalf("promoted = %d, want 0 while the campaign is off", n)
	}
}

func TestSelfscanLoopReturnsOnCancel(t *testing.T) {
	t.Setenv(campaignEnabledEnv, "1")
	s := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		s.selfscanLoop(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("selfscanLoop did not return after context cancel")
	}
}

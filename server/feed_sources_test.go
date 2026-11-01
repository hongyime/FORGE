package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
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

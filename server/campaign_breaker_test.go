package server

import (
	"testing"
	"time"
)

func TestCampaignStartDelayChecksAllPausedProviders(t *testing.T) {
	s, _ := newCreationTestServer(t)

	// Before any rate limit, start delay is based purely on base jitter
	initialDelay := s.campaignStartDelay("feed")

	// Trigger rate limits for a specific recipe provider (threshold=3)
	for i := 0; i < 3; i++ {
		s.noteProviderRateLimit("test-recipe-scanner", "error: HTTP 429 Too Many Requests: rate limit exceeded", "")
	}

	// Now check campaignStartDelay for "feed" (or any provider)
	delay := s.campaignStartDelay("feed")

	// The delay must be deferred by the provider cooldown (default 900s, at least > 60s)
	if delay < 60*time.Second {
		t.Fatalf("expected campaign start delay to reflect recipe provider cooldown (>60s), got %v (initial %v)", delay, initialDelay)
	}
}

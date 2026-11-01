package server

import (
	"strings"
	"testing"
	"time"
)

func providerBreakerFixture(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "4")
	t.Setenv(campaignMaxActiveEnv, "2")
	t.Setenv(rateLimitThresholdEnv, "3")
	t.Setenv(rateLimitWindowEnv, "600")
	t.Setenv(providerCooldownEnv, "900")
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key LIKE 'campaign:breaker:%'`)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_ = m.Close()
	})
	return m
}

func TestProviderBreakerPausesAfterThree429s(t *testing.T) {
	m := providerBreakerFixture(t)
	provider := "provider-" + strings.ReplaceAll(t.Name(), "/", "-")
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := m.observeProviderRateLimit(provider, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	if m.campaignProviderPaused(provider, now) {
		t.Fatal("provider paused before the threshold")
	}
	if err := m.observeProviderRateLimit(provider, now, 0); err != nil {
		t.Fatal(err)
	}
	if !m.campaignProviderPaused(provider, now.Add(time.Minute)) {
		t.Fatal("provider not paused after three 429s")
	}
	if ok, reason := m.campaignAdmitProviderTarget("paused-target.test", 1, provider, now.Add(time.Minute)); ok || reason != "provider_paused" {
		t.Fatalf("admission ok=%v reason=%q, want provider_paused", ok, reason)
	}
	if strings.Contains(providerBreakerKey(provider), provider) {
		t.Fatal("breaker key contains the raw provider id")
	}
}

func TestRetryAfterExtendsCooldown(t *testing.T) {
	m := providerBreakerFixture(t)
	provider := "retry-after-" + strings.ReplaceAll(t.Name(), "/", "-")
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := m.observeProviderRateLimit(provider, now, 2*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if !m.campaignProviderPaused(provider, now.Add(20*time.Minute)) {
		t.Fatal("cooldown was not extended by Retry-After past the 15-minute default")
	}
	if m.campaignProviderPaused(provider, now.Add(2*time.Hour+time.Minute)) {
		t.Fatal("provider still paused past the Retry-After window")
	}
}

func TestBreakerStatePersistsAcrossRestart(t *testing.T) {
	m := providerBreakerFixture(t)
	provider := "persist-" + strings.ReplaceAll(t.Name(), "/", "-")
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := m.observeProviderRateLimit(provider, now, 0); err != nil {
			t.Fatal(err)
		}
	}
	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("restarted manager: %v", err)
	}
	defer restarted.Close()
	if !restarted.campaignProviderPaused(provider, now.Add(time.Minute)) {
		t.Fatal("breaker pause did not survive the restart")
	}
}

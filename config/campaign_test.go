package config

import (
	"os"
	"path/filepath"
	"testing"
)

var campaignEnvKeys = []string{
	"FORGE_CAMPAIGN_ENABLED",
	"FORGE_REDISCOVERY_INTERVAL_MINUTES",
	"FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS",
	"FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS",
	"FORGE_CAMPAIGN_MEMORY_RESERVE_MB",
	"FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB",
	"FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN",
	"FORGE_AUTOPILOT_START_DELAY_SECONDS_MAX",
	"FORGE_AUTOPILOT_BURST_SIZE",
	"FORGE_AUTOPILOT_BURST_PAUSE_SECONDS",
	"FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD",
	"FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS",
	"FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS",
	"FORGE_NEVER_START_APEXES",
	"FORGE_EGRESS_GATE",
	"FORGE_EGRESS_ALLOW_DIRECT",
	"FORGE_EGRESS_TUNNEL_OK",
	"FORGE_EGRESS_RESIDENTIAL_BASELINE",
	"FORGE_RSS_FEEDS",
	"FORGE_URLSCAN_API_KEY",
	"FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES",
	"FORGE_DISCOVERY_SOURCES_INTERVAL_MINUTES",
	"FORGE_NVD_MAX_PAGES",
}

func clearCampaignEnv(t *testing.T) {
	t.Helper()
	for _, key := range campaignEnvKeys {
		t.Setenv(key, "")
	}
}

func TestCampaignConfigKeysParseAndValidate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("FORGE_CONFIG", cfgPath)
	clearCampaignEnv(t)

	cfg, err := LoadCampaign()
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if cfg.GlobalFanoutSlots != 15 || cfg.MaxActiveTargets != 100 || cfg.StartDelaySecondsMin != 10 ||
		cfg.StartDelaySecondsMax != 30 || cfg.BurstSize != 2 || cfg.EgressGate != "warn" ||
		cfg.RediscoveryIntervalMinutes != 360 || cfg.CloudDiscoveryIntervalMinutes != 1440 ||
		cfg.DiscoverySourcesIntervalMinutes != 1440 || cfg.NVDMaxPages != 5 {
		t.Fatalf("defaults = %+v", cfg)
	}

	if err := os.WriteFile(cfgPath, []byte(`{
		"campaign_enabled": false,
		"rediscovery_interval_minutes": 120,
		"autopilot_global_fanout_slots": 6,
		"autopilot_max_active_targets": 3,
		"campaign_memory_reserve_mb": 2048,
		"campaign_p95_worker_memory_mb": 512,
		"autopilot_start_delay_seconds_min": 5,
		"autopilot_start_delay_seconds_max": 15,
		"autopilot_burst_size": 4,
		"autopilot_burst_pause_seconds": 240,
		"autopilot_rate_limit_threshold": 5,
		"autopilot_rate_limit_window_seconds": 300,
		"autopilot_provider_cooldown_seconds": 600,
		"never_start_apexes": "example.com",
		"egress_gate": "enforce",
		"egress_allow_direct": true,
		"egress_tunnel_ok": true,
		"egress_residential_baseline": "192.0.2.10",
		"rss_feeds": "https://news.example.test/rss",
		"urlscan_api_key": "file-key",
		"cloud_discovery_interval_minutes": 90,
		"discovery_sources_interval_minutes": 120,
		"nvd_max_pages": 2
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadCampaign()
	if err != nil {
		t.Fatalf("file values: %v", err)
	}
	if cfg.Enabled || cfg.RediscoveryIntervalMinutes != 120 || cfg.GlobalFanoutSlots != 6 ||
		cfg.MaxActiveTargets != 3 || cfg.MemoryReserveMB != 2048 || cfg.P95WorkerMemoryMB != 512 ||
		cfg.StartDelaySecondsMin != 5 || cfg.StartDelaySecondsMax != 15 || cfg.BurstSize != 4 ||
		cfg.BurstPauseSeconds != 240 || cfg.RateLimitThreshold != 5 || cfg.RateLimitWindowSeconds != 300 ||
		cfg.ProviderCooldownSeconds != 600 || cfg.NeverStartApexes != "example.com" ||
		cfg.EgressGate != "enforce" || !cfg.EgressAllowDirect || !cfg.EgressTunnelOK ||
		cfg.EgressResidentialBaseline != "192.0.2.10" || cfg.RSSFeeds == "" ||
		cfg.URLScanAPIKey != "file-key" || cfg.CloudDiscoveryIntervalMinutes != 90 ||
		cfg.DiscoverySourcesIntervalMinutes != 120 || cfg.NVDMaxPages != 2 {
		t.Fatalf("file config = %+v", cfg)
	}

	// Environment wins over the file.
	t.Setenv("FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS", "9")
	t.Setenv("FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS", "4")
	t.Setenv("FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN", "20")
	t.Setenv("FORGE_AUTOPILOT_START_DELAY_SECONDS_MAX", "40")
	t.Setenv("FORGE_AUTOPILOT_BURST_SIZE", "6")
	t.Setenv("FORGE_AUTOPILOT_BURST_PAUSE_SECONDS", "90")
	t.Setenv("FORGE_EGRESS_GATE", "off")
	t.Setenv("FORGE_EGRESS_TUNNEL_OK", "0")
	t.Setenv("FORGE_CAMPAIGN_ENABLED", "1")
	t.Setenv("FORGE_NVD_MAX_PAGES", "7")
	cfg, err = LoadCampaign()
	if err != nil {
		t.Fatalf("env overrides: %v", err)
	}
	if cfg.GlobalFanoutSlots != 9 || cfg.MaxActiveTargets != 4 || cfg.StartDelaySecondsMin != 20 ||
		cfg.StartDelaySecondsMax != 40 || cfg.BurstSize != 6 || cfg.BurstPauseSeconds != 90 ||
		cfg.EgressGate != "off" || cfg.EgressTunnelOK || !cfg.Enabled || cfg.NVDMaxPages != 7 {
		t.Fatalf("env config = %+v", cfg)
	}
}

func TestInvalidCampaignConfigsRejected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "absent.json"))
	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"negative slots", "FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS", "-1"},
		{"negative active targets", "FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS", "-2"},
		{"negative burst", "FORGE_AUTOPILOT_BURST_SIZE", "-3"},
		{"bad gate", "FORGE_EGRESS_GATE", "sometimes"},
		{"non-numeric", "FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD", "many"},
		{"negative nvd pages", "FORGE_NVD_MAX_PAGES", "-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearCampaignEnv(t)
			t.Setenv(tc.key, tc.val)
			if _, err := LoadCampaign(); err == nil {
				t.Fatalf("%s=%q was accepted", tc.key, tc.val)
			}
		})
	}
	t.Run("inverted delay", func(t *testing.T) {
		clearCampaignEnv(t)
		t.Setenv("FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN", "40")
		t.Setenv("FORGE_AUTOPILOT_START_DELAY_SECONDS_MAX", "10")
		if _, err := LoadCampaign(); err == nil {
			t.Fatal("min>max delay was accepted")
		}
	})
}

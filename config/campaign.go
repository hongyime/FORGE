package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// CampaignConfig is the consolidated configuration surface for the campaign
// loops introduced by the autonomy work: scheduler slots, jitter/burst, provider
// breaker, re-discovery, cloud discovery, mega-domain roots, egress gate and the
// feed sources. Env keys win over the JSON file (same precedence as the rest of
// this package).
type CampaignConfig struct {
	Enabled                         bool
	RediscoveryIntervalMinutes      int
	GlobalFanoutSlots               int
	MaxActiveTargets                int
	MemoryReserveMB                 int
	P95WorkerMemoryMB               int
	StartDelaySecondsMin            int
	StartDelaySecondsMax            int
	BurstSize                       int
	BurstPauseSeconds               int
	RateLimitThreshold              int
	RateLimitWindowSeconds          int
	ProviderCooldownSeconds         int
	NeverStartApexes                string
	EgressGate                      string
	EgressAllowDirect               bool
	EgressTunnelOK                  bool
	EgressResidentialBaseline       string
	RSSFeeds                        string
	URLScanAPIKey                   string
	CloudDiscoveryIntervalMinutes   int
	DiscoverySourcesIntervalMinutes int
	NVDMaxPages                     int
	// FofaCIDRs is a comma-separated list of CIDR ranges to query via FOFA for
	// CVE-fingerprint-matching hosts. Requires FofaEmail + FORGE_FOFA_API_KEY.
	FofaCIDRs string
	// ShodanCIDRs is a comma-separated list of CIDR ranges to query via Shodan
	// for CVE-fingerprint-matching hosts. Requires FORGE_SHODAN_API_KEY.
	ShodanCIDRs string
}

// defaultRSSFeeds is the default set of security advisory feeds ingested at
// campaign startup. Operators can override with FORGE_RSS_FEEDS or rss_feeds in
// the campaign config file; an empty string disables RSS ingestion entirely.
const defaultRSSFeeds = "https://www.cisa.gov/uscert/ncas/all.xml," +
	"https://www.exploit-db.com/rss.xml," +
	"https://seclists.org/rss/fulldisclosure.rss"

// DefaultCampaignConfig returns the documented defaults.
func DefaultCampaignConfig() CampaignConfig {
	return CampaignConfig{
		Enabled:                         true,
		RediscoveryIntervalMinutes:      360,
		GlobalFanoutSlots:               15,
		MaxActiveTargets:                100,
		MemoryReserveMB:                 4096,
		StartDelaySecondsMin:            10,
		StartDelaySecondsMax:            30,
		BurstSize:                       2,
		BurstPauseSeconds:               180,
		RateLimitThreshold:              3,
		RateLimitWindowSeconds:          600,
		ProviderCooldownSeconds:         900,
		EgressGate:                      "warn",
		RSSFeeds:                        defaultRSSFeeds,
		CloudDiscoveryIntervalMinutes:   1440,
		DiscoverySourcesIntervalMinutes: 1440,
		NVDMaxPages:                     5,
	}
}

type campaignFile struct {
	CampaignEnabled                  *bool   `json:"campaign_enabled"`
	RediscoveryIntervalMinutes       *int    `json:"rediscovery_interval_minutes"`
	AutopilotGlobalFanoutSlots       *int    `json:"autopilot_global_fanout_slots"`
	AutopilotMaxActiveTargets        *int    `json:"autopilot_max_active_targets"`
	CampaignMemoryReserveMB          *int    `json:"campaign_memory_reserve_mb"`
	CampaignP95WorkerMemoryMB        *int    `json:"campaign_p95_worker_memory_mb"`
	AutopilotStartDelaySecondsMin    *int    `json:"autopilot_start_delay_seconds_min"`
	AutopilotStartDelaySecondsMax    *int    `json:"autopilot_start_delay_seconds_max"`
	AutopilotBurstSize               *int    `json:"autopilot_burst_size"`
	AutopilotBurstPauseSeconds       *int    `json:"autopilot_burst_pause_seconds"`
	AutopilotRateLimitThreshold      *int    `json:"autopilot_rate_limit_threshold"`
	AutopilotRateLimitWindowSeconds  *int    `json:"autopilot_rate_limit_window_seconds"`
	AutopilotProviderCooldownSeconds *int    `json:"autopilot_provider_cooldown_seconds"`
	NeverStartApexes                 *string `json:"never_start_apexes"`
	EgressGate                       *string `json:"egress_gate"`
	EgressAllowDirect                *bool   `json:"egress_allow_direct"`
	EgressTunnelOK                   *bool   `json:"egress_tunnel_ok"`
	EgressResidentialBaseline        *string `json:"egress_residential_baseline"`
	RSSFeeds                         *string `json:"rss_feeds"`
	URLScanAPIKey                    *string `json:"urlscan_api_key"`
	CloudDiscoveryIntervalMinutes    *int    `json:"cloud_discovery_interval_minutes"`
	DiscoverySourcesIntervalMinutes  *int    `json:"discovery_sources_interval_minutes"`
	NVDMaxPages                      *int    `json:"nvd_max_pages"`
	FofaCIDRs                        *string `json:"fofa_cidrs"`
	ShodanCIDRs                      *string `json:"shodan_cidrs"`
}

// LoadCampaign resolves the campaign config with env > JSON file > defaults and
// validates the provided values. A negative integer, inverted delay range or
// unknown egress mode is an error (callers fall back to defaults).
func LoadCampaign() (CampaignConfig, error) {
	cfg := DefaultCampaignConfig()
	var file campaignFile
	if b, err := os.ReadFile(Path()); err == nil {
		_ = unmarshalCampaign(b, &file)
	}
	applyCampaignFile(&cfg, file)
	if err := applyCampaignEnv(&cfg); err != nil {
		return DefaultCampaignConfig(), err
	}
	if err := validateCampaign(cfg); err != nil {
		return DefaultCampaignConfig(), err
	}
	return cfg, nil
}

func applyCampaignFile(cfg *CampaignConfig, f campaignFile) {
	setInt := func(v *int, dst *int) {
		if v != nil {
			*dst = *v
		}
	}
	setBool := func(v *bool, dst *bool) {
		if v != nil {
			*dst = *v
		}
	}
	setStr := func(v *string, dst *string) {
		if v != nil {
			*dst = *v
		}
	}
	setBool(f.CampaignEnabled, &cfg.Enabled)
	setInt(f.RediscoveryIntervalMinutes, &cfg.RediscoveryIntervalMinutes)
	setInt(f.AutopilotGlobalFanoutSlots, &cfg.GlobalFanoutSlots)
	setInt(f.AutopilotMaxActiveTargets, &cfg.MaxActiveTargets)
	setInt(f.CampaignMemoryReserveMB, &cfg.MemoryReserveMB)
	setInt(f.CampaignP95WorkerMemoryMB, &cfg.P95WorkerMemoryMB)
	setInt(f.AutopilotStartDelaySecondsMin, &cfg.StartDelaySecondsMin)
	setInt(f.AutopilotStartDelaySecondsMax, &cfg.StartDelaySecondsMax)
	setInt(f.AutopilotBurstSize, &cfg.BurstSize)
	setInt(f.AutopilotBurstPauseSeconds, &cfg.BurstPauseSeconds)
	setInt(f.AutopilotRateLimitThreshold, &cfg.RateLimitThreshold)
	setInt(f.AutopilotRateLimitWindowSeconds, &cfg.RateLimitWindowSeconds)
	setInt(f.AutopilotProviderCooldownSeconds, &cfg.ProviderCooldownSeconds)
	setStr(f.NeverStartApexes, &cfg.NeverStartApexes)
	setStr(f.EgressGate, &cfg.EgressGate)
	setBool(f.EgressAllowDirect, &cfg.EgressAllowDirect)
	setBool(f.EgressTunnelOK, &cfg.EgressTunnelOK)
	setStr(f.EgressResidentialBaseline, &cfg.EgressResidentialBaseline)
	setStr(f.RSSFeeds, &cfg.RSSFeeds)
	setStr(f.URLScanAPIKey, &cfg.URLScanAPIKey)
	setInt(f.CloudDiscoveryIntervalMinutes, &cfg.CloudDiscoveryIntervalMinutes)
	setInt(f.DiscoverySourcesIntervalMinutes, &cfg.DiscoverySourcesIntervalMinutes)
	setInt(f.NVDMaxPages, &cfg.NVDMaxPages)
	setStr(f.FofaCIDRs, &cfg.FofaCIDRs)
	setStr(f.ShodanCIDRs, &cfg.ShodanCIDRs)
}

func applyCampaignEnv(cfg *CampaignConfig) error {
	intEnv := func(name string, dst *int) error {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			return nil
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("%s: %q is not an integer", name, raw)
		}
		*dst = n
		return nil
	}
	boolEnv := func(name string, dst *bool) {
		raw := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
		switch raw {
		case "1", "true", "yes", "on":
			*dst = true
		case "0", "false", "no", "off":
			*dst = false
		}
	}
	strEnv := func(name string, dst *string) {
		if raw := strings.TrimSpace(os.Getenv(name)); raw != "" {
			*dst = raw
		}
	}
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("FORGE_CAMPAIGN_ENABLED"))); raw != "" {
		switch raw {
		case "1", "true", "yes", "on":
			cfg.Enabled = true
		case "0", "false", "no", "off":
			cfg.Enabled = false
		}
	}
	for _, pair := range []struct {
		env string
		dst *int
	}{
		{"FORGE_REDISCOVERY_INTERVAL_MINUTES", &cfg.RediscoveryIntervalMinutes},
		{"FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS", &cfg.GlobalFanoutSlots},
		{"FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS", &cfg.MaxActiveTargets},
		{"FORGE_CAMPAIGN_MEMORY_RESERVE_MB", &cfg.MemoryReserveMB},
		{"FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB", &cfg.P95WorkerMemoryMB},
		{"FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN", &cfg.StartDelaySecondsMin},
		{"FORGE_AUTOPILOT_START_DELAY_SECONDS_MAX", &cfg.StartDelaySecondsMax},
		{"FORGE_AUTOPILOT_BURST_SIZE", &cfg.BurstSize},
		{"FORGE_AUTOPILOT_BURST_PAUSE_SECONDS", &cfg.BurstPauseSeconds},
		{"FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD", &cfg.RateLimitThreshold},
		{"FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS", &cfg.RateLimitWindowSeconds},
		{"FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS", &cfg.ProviderCooldownSeconds},
		{"FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES", &cfg.CloudDiscoveryIntervalMinutes},
		{"FORGE_DISCOVERY_SOURCES_INTERVAL_MINUTES", &cfg.DiscoverySourcesIntervalMinutes},
		{"FORGE_NVD_MAX_PAGES", &cfg.NVDMaxPages},
	} {
		if err := intEnv(pair.env, pair.dst); err != nil {
			return err
		}
	}
	boolEnv("FORGE_EGRESS_ALLOW_DIRECT", &cfg.EgressAllowDirect)
	boolEnv("FORGE_EGRESS_TUNNEL_OK", &cfg.EgressTunnelOK)
	strEnv("FORGE_NEVER_START_APEXES", &cfg.NeverStartApexes)
	strEnv("FORGE_EGRESS_GATE", &cfg.EgressGate)
	strEnv("FORGE_EGRESS_RESIDENTIAL_BASELINE", &cfg.EgressResidentialBaseline)
	strEnv("FORGE_RSS_FEEDS", &cfg.RSSFeeds)
	strEnv("FORGE_URLSCAN_API_KEY", &cfg.URLScanAPIKey)
	strEnv("FORGE_FOFA_CIDRS", &cfg.FofaCIDRs)
	strEnv("FORGE_SHODAN_CIDRS", &cfg.ShodanCIDRs)
	return nil
}

func validateCampaign(cfg CampaignConfig) error {
	if cfg.RediscoveryIntervalMinutes < 0 || cfg.GlobalFanoutSlots < 0 || cfg.MaxActiveTargets < 0 ||
		cfg.MemoryReserveMB < 0 || cfg.P95WorkerMemoryMB < 0 || cfg.StartDelaySecondsMin < 0 ||
		cfg.StartDelaySecondsMax < 0 || cfg.BurstSize < 0 || cfg.BurstPauseSeconds < 0 ||
		cfg.RateLimitThreshold < 0 || cfg.RateLimitWindowSeconds < 0 ||
		cfg.ProviderCooldownSeconds < 0 || cfg.CloudDiscoveryIntervalMinutes < 0 ||
		cfg.DiscoverySourcesIntervalMinutes < 0 || cfg.NVDMaxPages < 0 {
		return fmt.Errorf("campaign config: negative values are not allowed")
	}
	if cfg.StartDelaySecondsMin > cfg.StartDelaySecondsMax {
		return fmt.Errorf("campaign config: start delay min (%d) exceeds max (%d)", cfg.StartDelaySecondsMin, cfg.StartDelaySecondsMax)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.EgressGate)) {
	case "off", "warn", "enforce":
	default:
		return fmt.Errorf("campaign config: egress_gate must be off|warn|enforce (got %q)", cfg.EgressGate)
	}
	return nil
}

func unmarshalCampaign(b []byte, out *campaignFile) error {
	return json.Unmarshal(b, out)
}

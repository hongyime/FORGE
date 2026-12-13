package config

import (
	"os"
	"strconv"
	"strings"
)

// Env is the typed operator environment contract for FORGE.
type Env struct {
	// RedisURL is the Redis connection URL (empty means unused).
	RedisURL string
	// DistributedEnabled turns on distributed coordination.
	DistributedEnabled bool
	// DistributedRole selects the node role: standalone, control or worker.
	DistributedRole string
	// TunnelEnabled turns on the operator tunnel endpoint and tool.
	TunnelEnabled bool
	// StateDBURL is the application state database URL.
	StateDBURL string
	// AuditDBURL is the audit log database URL.
	AuditDBURL string
	// ShodanAPIKey is the Shodan API credential.
	ShodanAPIKey string
	// FofaEmail is the FOFA account email for API authentication.
	FofaEmail string
	// FofaAPIKey is the FOFA API credential.
	FofaAPIKey string
	// HIBPAPIKey is the Have I Been Pwned API credential.
	HIBPAPIKey string
	// DehashedAPIKey is the DeHashed API credential.
	DehashedAPIKey string
	// URLScanAPIKey is the urlscan.io API credential.
	URLScanAPIKey string
	// GitHubToken is the GitHub API credential.
	GitHubToken string
	// GitLabToken is the GitLab API credential.
	GitLabToken string
	// CRTShBaseURL is the crt.sh base URL.
	CRTShBaseURL string
	// WaybackBaseURL is the Wayback Machine base URL.
	WaybackBaseURL string
	// CommonCrawlBaseURL is the Common Crawl index base URL.
	CommonCrawlBaseURL string
	// ScopeManifest is the path to the authorized scope manifest.
	ScopeManifest string
	// ROEID identifies the rules-of-engagement record.
	ROEID string
	// EngagementKey identifies the engagement.
	EngagementKey string
	// Operator identifies the human operator.
	Operator string
	// OfflineStrict forbids all outbound network access.
	OfflineStrict bool
	// NoTor prevents Tor egress.
	NoTor bool
	// TorEnabled enables Tor daemon integration.
	TorEnabled bool
	// TorControlPort is the Tor control port (default 9051).
	TorControlPort int
	// TorSOCKSPort is the Tor SOCKS port (default 9050).
	TorSOCKSPort int
	// KEVQueryLimit caps the number of top-scoring CVEs returned by the KEV
	// prioritization query. Default 50.
	KEVQueryLimit int
	// CVEHotRescanDays is the rescan interval for hot-tier CVEs (top 50).
	// Default 7 days.
	CVEHotRescanDays int
	// CVEWarmRescanDays is the rescan interval for warm-tier CVEs.
	// Default 30 days.
	CVEWarmRescanDays int
	// ExpandBatchSize is the number of seed IPs to enqueue per CVE discovery cycle.
	// Default 20.
	ExpandBatchSize int
	// CIDRNmapParallel is the max concurrent nmap processes during neighborhood expansion.
	// Default 5.
	CIDRNmapParallel int
	// FOFABrowserProfile is the path to Chrome user data directory for FOFA browser login.
	// If empty, browser-based FOFA queries are disabled.
	FOFABrowserProfile string
	// FOFAHostOverride is the FOFA API host override (default: fofa.info).
	FOFAHostOverride string
	// FOFARegion is the FOFA region code for regional API endpoints.
	FOFARegion string
	// WebUserAgent is the User-Agent sent by the web fetcher.
	WebUserAgent string
	// WebTimeoutSeconds is the web request timeout in seconds.
	WebTimeoutSeconds int
	// WebMaxBytes is the maximum web response body size in bytes.
	WebMaxBytes int
	// ShellAutoBackgroundSeconds is the longest foreground Bash/shell wait.
	ShellAutoBackgroundSeconds int
	// ShellInlineOutputBytes is the maximum command output returned inline.
	ShellInlineOutputBytes int
	// ShellScratchPreviewBytes caps the preview retained for scratch output.
	ShellScratchPreviewBytes int
	// ShellHardOutputBytes terminates commands that exceed the output budget.
	ShellHardOutputBytes int
	// ShellStaleReadThreshold is the identical passive-read warning threshold.
	ShellStaleReadThreshold int
	// EventMirrorBatchSize is the pending-event threshold for JSONL mirroring.
	EventMirrorBatchSize int
	// EventMirrorMaxAgeSeconds bounds how long an event can wait before mirroring.
	EventMirrorMaxAgeSeconds int
	// SecurityHeadersStrict requires strict security headers.
	SecurityHeadersStrict bool
	// SecurityHeadersHSTSMaxAge is the HSTS max-age in seconds.
	SecurityHeadersHSTSMaxAge int
	// ConnectorPluginDirs lists extra connector plugin directories.
	ConnectorPluginDirs []string

	warnings []string
}

// LoadEnv reads the FORGE operator environment, applying defaults and clamping invalid values into Warnings.
func LoadEnv() Env {
	var w []string
	var e Env
	e.RedisURL = envString("FORGE_REDIS_URL", "")
	e.DistributedEnabled = envBool("FORGE_DISTRIBUTED_ENABLED", false, &w)
	e.DistributedRole = envString("FORGE_DISTRIBUTED_ROLE", "standalone")
	e.TunnelEnabled = envBool("FORGE_TUNNEL_ENABLED", false, &w)
	e.StateDBURL = envString("FORGE_STATE_DB_URL", "")
	e.AuditDBURL = envString("FORGE_AUDIT_DB_URL", "")
	e.ShodanAPIKey = envString("FORGE_SHODAN_API_KEY", "")
	e.FofaEmail = envString("FORGE_FOFA_EMAIL", "")
	e.FofaAPIKey = envString("FORGE_FOFA_API_KEY", "")
	e.HIBPAPIKey = envString("FORGE_HIBP_API_KEY", "")
	e.DehashedAPIKey = envString("FORGE_DEHASHED_API_KEY", "")
	e.URLScanAPIKey = envString("FORGE_URLSCAN_API_KEY", "")
	e.GitHubToken = envString("FORGE_GITHUB_TOKEN", "")
	e.GitLabToken = envString("FORGE_GITLAB_TOKEN", "")
	e.CRTShBaseURL = envString("FORGE_CRTSH_BASE_URL", "https://crt.sh")
	e.WaybackBaseURL = envString("FORGE_WAYBACK_BASE_URL", "http://web.archive.org")
	e.CommonCrawlBaseURL = envString("FORGE_COMMONCRAWL_BASE_URL", "https://index.commoncrawl.org")
	e.ScopeManifest = envString("FORGE_SCOPE_MANIFEST", "scope.txt")
	e.ROEID = envString("FORGE_ROE_ID", "")
	e.EngagementKey = envString("FORGE_ENGAGEMENT_KEY", "")
	e.Operator = envString("FORGE_OPERATOR", "")
	e.OfflineStrict = envBool("FORGE_OFFLINE_STRICT", false, &w)
	e.NoTor = envBool("FORGE_NO_TOR", true, &w)
	e.TorEnabled = envBool("FORGE_TOR_ENABLED", false, &w)
	e.TorControlPort = envInt("FORGE_TOR_CONTROL_PORT", 9051, 1, 65535, &w)
	e.TorSOCKSPort = envInt("FORGE_TOR_SOCKS_PORT", 9050, 1, 65535, &w)
	e.WebUserAgent = envString("FORGE_WEB_USER_AGENT", "forge/1.0")
	e.WebTimeoutSeconds = envInt("FORGE_WEB_TIMEOUT_SECONDS", 20, 1, 300, &w)
	e.WebMaxBytes = envInt("FORGE_WEB_MAX_BYTES", 2_000_000, 1024, 20_000_000, &w)
	e.ShellAutoBackgroundSeconds = envInt("FORGE_SHELL_AUTO_BACKGROUND_SECONDS", 60, 1, 600, &w)
	e.ShellInlineOutputBytes = envInt("FORGE_SHELL_INLINE_OUTPUT_BYTES", 15<<10, 1024, 1<<20, &w)
	e.ShellScratchPreviewBytes = envInt("FORGE_SHELL_SCRATCH_PREVIEW_BYTES", 100<<10, 1024, 5<<20, &w)
	e.ShellHardOutputBytes = envInt("FORGE_SHELL_HARD_OUTPUT_BYTES", 5<<20, 1024, 50<<20, &w)
	e.ShellStaleReadThreshold = envInt("FORGE_SHELL_STALE_READ_THRESHOLD", 3, 1, 20, &w)
	e.EventMirrorBatchSize = envInt("FORGE_EVENT_MIRROR_BATCH_SIZE", 16, 1, 1024, &w)
	e.EventMirrorMaxAgeSeconds = envInt("FORGE_EVENT_MIRROR_MAX_AGE_SECONDS", 45, 1, 3600, &w)
	e.SecurityHeadersStrict = envBool("FORGE_SECURITY_HEADERS_STRICT", false, &w)
	e.SecurityHeadersHSTSMaxAge = envInt("FORGE_SECURITY_HEADERS_HSTS_MAX_AGE", 0, 0, int(^uint(0)>>1), &w)
	e.ConnectorPluginDirs = envList("FORGE_CONNECTOR_PLUGIN_DIRS")
	e.KEVQueryLimit = envInt("FORGE_KEV_QUERY_LIMIT", 500, 1, 500, &w)
	e.CVEHotRescanDays = envInt("FORGE_CVE_HOT_RESCAN_DAYS", 7, 1, 365, &w)
	e.CVEWarmRescanDays = envInt("FORGE_CVE_WARM_RESCAN_DAYS", 30, 1, 365, &w)
	e.ExpandBatchSize = envInt("FORGE_EXPAND_BATCH", 20, 1, 100, &w)
	e.CIDRNmapParallel = envInt("FORGE_CIDR_NMAP_PARALLEL", 5, 1, 50, &w)
	e.FOFABrowserProfile = envString("FORGE_FOFA_BROWSER_PROFILE", "")
	e.FOFAHostOverride = envString("FORGE_FOFA_HOST", "")
	e.FOFARegion = envString("FORGE_FOFA_REGION", "")
	e.warnings = w
	return e
}

// Redacted returns the environment keyed by variable name with every secret masked.
func (e Env) Redacted() map[string]string {
	m := map[string]string{
		"FORGE_REDIS_URL":                     e.RedisURL,
		"FORGE_DISTRIBUTED_ENABLED":           strconv.FormatBool(e.DistributedEnabled),
		"FORGE_TUNNEL_ENABLED":                strconv.FormatBool(e.TunnelEnabled),
		"FORGE_STATE_DB_URL":                  e.StateDBURL,
		"FORGE_AUDIT_DB_URL":                  e.AuditDBURL,
		"FORGE_CRTSH_BASE_URL":                e.CRTShBaseURL,
		"FORGE_WAYBACK_BASE_URL":              e.WaybackBaseURL,
		"FORGE_COMMONCRAWL_BASE_URL":          e.CommonCrawlBaseURL,
		"FORGE_SCOPE_MANIFEST":                e.ScopeManifest,
		"FORGE_ROE_ID":                        e.ROEID,
		"FORGE_ENGAGEMENT_KEY":                e.EngagementKey,
		"FORGE_OPERATOR":                      e.Operator,
		"FORGE_OFFLINE_STRICT":                strconv.FormatBool(e.OfflineStrict),
		"FORGE_NO_TOR":                        strconv.FormatBool(e.NoTor),
		"FORGE_TOR_ENABLED":                   strconv.FormatBool(e.TorEnabled),
		"FORGE_TOR_CONTROL_PORT":              strconv.Itoa(e.TorControlPort),
		"FORGE_TOR_SOCKS_PORT":                strconv.Itoa(e.TorSOCKSPort),
		"FORGE_WEB_USER_AGENT":                e.WebUserAgent,
		"FORGE_WEB_TIMEOUT_SECONDS":           strconv.Itoa(e.WebTimeoutSeconds),
		"FORGE_WEB_MAX_BYTES":                 strconv.Itoa(e.WebMaxBytes),
		"FORGE_SHELL_AUTO_BACKGROUND_SECONDS": strconv.Itoa(e.ShellAutoBackgroundSeconds),
		"FORGE_SHELL_INLINE_OUTPUT_BYTES":     strconv.Itoa(e.ShellInlineOutputBytes),
		"FORGE_SHELL_SCRATCH_PREVIEW_BYTES":   strconv.Itoa(e.ShellScratchPreviewBytes),
		"FORGE_SHELL_HARD_OUTPUT_BYTES":       strconv.Itoa(e.ShellHardOutputBytes),
		"FORGE_SHELL_STALE_READ_THRESHOLD":    strconv.Itoa(e.ShellStaleReadThreshold),
		"FORGE_EVENT_MIRROR_BATCH_SIZE":       strconv.Itoa(e.EventMirrorBatchSize),
		"FORGE_EVENT_MIRROR_MAX_AGE_SECONDS":  strconv.Itoa(e.EventMirrorMaxAgeSeconds),
		"FORGE_SECURITY_HEADERS_STRICT":       strconv.FormatBool(e.SecurityHeadersStrict),
		"FORGE_SECURITY_HEADERS_HSTS_MAX_AGE": strconv.Itoa(e.SecurityHeadersHSTSMaxAge),
		"FORGE_CONNECTOR_PLUGIN_DIRS":         strings.Join(e.ConnectorPluginDirs, ","),
		"FORGE_DISTRIBUTED_ROLE":              e.DistributedRole,
	}
	secrets := map[string]string{
		"FORGE_SHODAN_API_KEY":   e.ShodanAPIKey,
		"FORGE_FOFA_EMAIL":       e.FofaEmail,
		"FORGE_FOFA_API_KEY":     e.FofaAPIKey,
		"FORGE_HIBP_API_KEY":     e.HIBPAPIKey,
		"FORGE_DEHASHED_API_KEY": e.DehashedAPIKey,
		"FORGE_URLSCAN_API_KEY":  e.URLScanAPIKey,
		"FORGE_GITHUB_TOKEN":     e.GitHubToken,
		"FORGE_GITLAB_TOKEN":     e.GitLabToken,
	}
	for k, v := range secrets {
		m[k] = redactSecret(v)
	}
	return m
}

// Warnings returns the non-fatal invalid-value diagnostics collected by LoadEnv.
func (e Env) Warnings() []string {
	return append([]string(nil), e.warnings...)
}

func redactSecret(v string) string {
	if v == "" {
		return "unset"
	}
	if len(v) <= 6 {
		return "set"
	}
	return v[:4] + "..." + v[len(v)-2:]
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool, w *[]string) bool {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	v, ok := parseBool(strings.TrimSpace(raw))
	if !ok {
		*w = append(*w, key+": invalid boolean "+strconv.Quote(raw)+", using default "+strconv.FormatBool(def))
		return def
	}
	return v
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(s) {
	case "true", "1", "yes", "on":
		return true, true
	case "false", "0", "no", "off":
		return false, true
	}
	return false, false
}

func envInt(key string, def, min, max int, w *[]string) int {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		*w = append(*w, key+": invalid integer "+strconv.Quote(raw)+", using default "+strconv.Itoa(def))
		return def
	}
	if n < min {
		*w = append(*w, key+": "+strconv.Itoa(n)+" below minimum "+strconv.Itoa(min)+", clamped")
		return min
	}
	if n > max {
		*w = append(*w, key+": "+strconv.Itoa(n)+" above maximum "+strconv.Itoa(max)+", clamped")
		return max
	}
	return n
}

func envList(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

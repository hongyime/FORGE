package config

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

var allEnvVars = []string{
	"FORGE_REDIS_URL",
	"FORGE_DISTRIBUTED_ENABLED",
	"FORGE_TUNNEL_ENABLED",
	"FORGE_STATE_DB_URL",
	"FORGE_AUDIT_DB_URL",
	"FORGE_SHODAN_API_KEY",
	"FORGE_HIBP_API_KEY",
	"FORGE_DEHASHED_API_KEY",
	"FORGE_URLSCAN_API_KEY",
	"FORGE_GITHUB_TOKEN",
	"FORGE_GITLAB_TOKEN",
	"FORGE_CRTSH_BASE_URL",
	"FORGE_WAYBACK_BASE_URL",
	"FORGE_COMMONCRAWL_BASE_URL",
	"FORGE_SCOPE_MANIFEST",
	"FORGE_ROE_ID",
	"FORGE_ENGAGEMENT_KEY",
	"FORGE_OPERATOR",
	"FORGE_OFFLINE_STRICT",
	"FORGE_NO_TOR",
	"FORGE_WEB_USER_AGENT",
	"FORGE_WEB_TIMEOUT_SECONDS",
	"FORGE_WEB_MAX_BYTES",
	"FORGE_SHELL_AUTO_BACKGROUND_SECONDS",
	"FORGE_SHELL_INLINE_OUTPUT_BYTES",
	"FORGE_SHELL_SCRATCH_PREVIEW_BYTES",
	"FORGE_SHELL_HARD_OUTPUT_BYTES",
	"FORGE_SHELL_STALE_READ_THRESHOLD",
	"FORGE_EVENT_MIRROR_BATCH_SIZE",
	"FORGE_EVENT_MIRROR_MAX_AGE_SECONDS",
	"FORGE_SECURITY_HEADERS_STRICT",
	"FORGE_SECURITY_HEADERS_HSTS_MAX_AGE",
	"FORGE_CONNECTOR_PLUGIN_DIRS",
}

func unsetEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		old, ok := os.LookupEnv(k)
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unset %s: %v", k, err)
		}
		t.Cleanup(func() {
			if ok {
				_ = os.Setenv(k, old)
				return
			}
			_ = os.Unsetenv(k)
		})
	}
}

func TestLoadEnvDefaults(t *testing.T) {
	unsetEnv(t, allEnvVars...)
	e := LoadEnv()

	if e.RedisURL != "" || e.DistributedEnabled || e.TunnelEnabled || e.StateDBURL != "" || e.AuditDBURL != "" {
		t.Fatalf("connection defaults wrong: %+v", e)
	}
	for name, v := range map[string]string{
		"shodan": e.ShodanAPIKey, "hibp": e.HIBPAPIKey, "dehashed": e.DehashedAPIKey,
		"urlscan": e.URLScanAPIKey, "github": e.GitHubToken, "gitlab": e.GitLabToken,
	} {
		if v != "" {
			t.Fatalf("%s secret default = %q, want empty", name, v)
		}
	}
	if e.CRTShBaseURL != "https://crt.sh" {
		t.Fatalf("crt.sh default = %q", e.CRTShBaseURL)
	}
	if e.WaybackBaseURL != "http://web.archive.org" {
		t.Fatalf("wayback default = %q", e.WaybackBaseURL)
	}
	if e.CommonCrawlBaseURL != "https://index.commoncrawl.org" {
		t.Fatalf("commoncrawl default = %q", e.CommonCrawlBaseURL)
	}
	if e.ScopeManifest != "scope.txt" {
		t.Fatalf("ScopeManifest default = %q", e.ScopeManifest)
	}
	if e.ROEID != "" || e.EngagementKey != "" || e.Operator != "" {
		t.Fatalf("engagement defaults wrong: %+v", e)
	}
	if e.OfflineStrict {
		t.Fatal("OfflineStrict must default to false")
	}
	if !e.NoTor {
		t.Fatal("NoTor must default to true")
	}
	if e.WebUserAgent != "forge/1.0" {
		t.Fatalf("WebUserAgent default = %q", e.WebUserAgent)
	}
	if e.WebTimeoutSeconds != 20 {
		t.Fatalf("WebTimeoutSeconds default = %d", e.WebTimeoutSeconds)
	}
	if e.WebMaxBytes != 2_000_000 {
		t.Fatalf("WebMaxBytes default = %d", e.WebMaxBytes)
	}
	if e.ShellAutoBackgroundSeconds != 60 || e.ShellInlineOutputBytes != 15<<10 ||
		e.ShellScratchPreviewBytes != 100<<10 || e.ShellHardOutputBytes != 5<<20 ||
		e.ShellStaleReadThreshold != 3 {
		t.Fatalf("shell limit defaults = %+v", e)
	}
	if e.EventMirrorBatchSize != 16 || e.EventMirrorMaxAgeSeconds != 45 {
		t.Fatalf("event mirror defaults = %+v", e)
	}
	if e.SecurityHeadersStrict {
		t.Fatal("SecurityHeadersStrict must default to false")
	}
	if e.SecurityHeadersHSTSMaxAge != 0 {
		t.Fatalf("HSTS default = %d", e.SecurityHeadersHSTSMaxAge)
	}
	if len(e.ConnectorPluginDirs) != 0 {
		t.Fatalf("plugin dirs default = %v", e.ConnectorPluginDirs)
	}
	if len(e.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", e.Warnings())
	}
}

func TestLoadEnvEventMirrorKnobsAreClampedAndRedacted(t *testing.T) {
	unsetEnv(t, "FORGE_EVENT_MIRROR_BATCH_SIZE", "FORGE_EVENT_MIRROR_MAX_AGE_SECONDS")
	t.Setenv("FORGE_EVENT_MIRROR_BATCH_SIZE", "0")
	t.Setenv("FORGE_EVENT_MIRROR_MAX_AGE_SECONDS", "99999")
	e := LoadEnv()
	if e.EventMirrorBatchSize != 1 || e.EventMirrorMaxAgeSeconds != 3600 {
		t.Fatalf("event mirror clamps = %d/%d", e.EventMirrorBatchSize, e.EventMirrorMaxAgeSeconds)
	}
	redacted := e.Redacted()
	if redacted["FORGE_EVENT_MIRROR_BATCH_SIZE"] != "1" || redacted["FORGE_EVENT_MIRROR_MAX_AGE_SECONDS"] != "3600" {
		t.Fatalf("event mirror redaction = %#v", redacted)
	}
}

func TestLoadEnvParsesSetValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		got  func(Env) string
		want string
	}{
		{"redis url", map[string]string{"FORGE_REDIS_URL": "redis://cache:6379/1"}, func(e Env) string { return e.RedisURL }, "redis://cache:6379/1"},
		{"distributed yes", map[string]string{"FORGE_DISTRIBUTED_ENABLED": "YES"}, func(e Env) string { return strconv.FormatBool(e.DistributedEnabled) }, "true"},
		{"tunnel on", map[string]string{"FORGE_TUNNEL_ENABLED": "yes"}, func(e Env) string { return strconv.FormatBool(e.TunnelEnabled) }, "true"},
		{"state db url", map[string]string{"FORGE_STATE_DB_URL": "postgres://state"}, func(e Env) string { return e.StateDBURL }, "postgres://state"},
		{"audit db url", map[string]string{"FORGE_AUDIT_DB_URL": "postgres://audit"}, func(e Env) string { return e.AuditDBURL }, "postgres://audit"},
		{"shodan key", map[string]string{"FORGE_SHODAN_API_KEY": "shodan-key-123456"}, func(e Env) string { return e.ShodanAPIKey }, "shodan-key-123456"},
		{"hibp key", map[string]string{"FORGE_HIBP_API_KEY": "hibp-key-123456"}, func(e Env) string { return e.HIBPAPIKey }, "hibp-key-123456"},
		{"dehashed key", map[string]string{"FORGE_DEHASHED_API_KEY": "dehashed-key-123456"}, func(e Env) string { return e.DehashedAPIKey }, "dehashed-key-123456"},
		{"urlscan key", map[string]string{"FORGE_URLSCAN_API_KEY": "urlscan-key-123456"}, func(e Env) string { return e.URLScanAPIKey }, "urlscan-key-123456"},
		{"github token", map[string]string{"FORGE_GITHUB_TOKEN": "ghp_token_123456"}, func(e Env) string { return e.GitHubToken }, "ghp_token_123456"},
		{"gitlab token", map[string]string{"FORGE_GITLAB_TOKEN": "glpat-token-123456"}, func(e Env) string { return e.GitLabToken }, "glpat-token-123456"},
		{"crtsh url", map[string]string{"FORGE_CRTSH_BASE_URL": "https://crt.example"}, func(e Env) string { return e.CRTShBaseURL }, "https://crt.example"},
		{"wayback url", map[string]string{"FORGE_WAYBACK_BASE_URL": "https://wb.example"}, func(e Env) string { return e.WaybackBaseURL }, "https://wb.example"},
		{"commoncrawl url", map[string]string{"FORGE_COMMONCRAWL_BASE_URL": "https://cc.example"}, func(e Env) string { return e.CommonCrawlBaseURL }, "https://cc.example"},
		{"scope manifest", map[string]string{"FORGE_SCOPE_MANIFEST": "./eng/scope.json"}, func(e Env) string { return e.ScopeManifest }, "./eng/scope.json"},
		{"roe id", map[string]string{"FORGE_ROE_ID": "ROE-7"}, func(e Env) string { return e.ROEID }, "ROE-7"},
		{"engagement key", map[string]string{"FORGE_ENGAGEMENT_KEY": "eng-42"}, func(e Env) string { return e.EngagementKey }, "eng-42"},
		{"operator", map[string]string{"FORGE_OPERATOR": "alice"}, func(e Env) string { return e.Operator }, "alice"},
		{"offline strict", map[string]string{"FORGE_OFFLINE_STRICT": "true"}, func(e Env) string { return strconv.FormatBool(e.OfflineStrict) }, "true"},
		{"no tor off", map[string]string{"FORGE_NO_TOR": "0"}, func(e Env) string { return strconv.FormatBool(e.NoTor) }, "false"},
		{"user agent", map[string]string{"FORGE_WEB_USER_AGENT": "recon-bot/2.0"}, func(e Env) string { return e.WebUserAgent }, "recon-bot/2.0"},
		{"timeout", map[string]string{"FORGE_WEB_TIMEOUT_SECONDS": "45"}, func(e Env) string { return strconv.Itoa(e.WebTimeoutSeconds) }, "45"},
		{"max bytes", map[string]string{"FORGE_WEB_MAX_BYTES": "5000"}, func(e Env) string { return strconv.Itoa(e.WebMaxBytes) }, "5000"},
		{"shell auto background", map[string]string{"FORGE_SHELL_AUTO_BACKGROUND_SECONDS": "45"}, func(e Env) string { return strconv.Itoa(e.ShellAutoBackgroundSeconds) }, "45"},
		{"shell inline cap", map[string]string{"FORGE_SHELL_INLINE_OUTPUT_BYTES": "16384"}, func(e Env) string { return strconv.Itoa(e.ShellInlineOutputBytes) }, "16384"},
		{"shell scratch preview", map[string]string{"FORGE_SHELL_SCRATCH_PREVIEW_BYTES": "131072"}, func(e Env) string { return strconv.Itoa(e.ShellScratchPreviewBytes) }, "131072"},
		{"shell hard cap", map[string]string{"FORGE_SHELL_HARD_OUTPUT_BYTES": "6291456"}, func(e Env) string { return strconv.Itoa(e.ShellHardOutputBytes) }, "6291456"},
		{"shell stale threshold", map[string]string{"FORGE_SHELL_STALE_READ_THRESHOLD": "4"}, func(e Env) string { return strconv.Itoa(e.ShellStaleReadThreshold) }, "4"},
		{"security strict", map[string]string{"FORGE_SECURITY_HEADERS_STRICT": "on"}, func(e Env) string { return strconv.FormatBool(e.SecurityHeadersStrict) }, "true"},
		{"hsts", map[string]string{"FORGE_SECURITY_HEADERS_HSTS_MAX_AGE": "86400"}, func(e Env) string { return strconv.Itoa(e.SecurityHeadersHSTSMaxAge) }, "86400"},
		{"plugin dirs", map[string]string{"FORGE_CONNECTOR_PLUGIN_DIRS": " a, b ,, c "}, func(e Env) string { return strings.Join(e.ConnectorPluginDirs, "|") }, "a|b|c"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, allEnvVars...)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			e := LoadEnv()
			if got := tc.got(e); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if len(e.Warnings()) != 0 {
				t.Fatalf("unexpected warnings: %v", e.Warnings())
			}
		})
	}
}

func TestEnvBadValuesClampAndWarn(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		got      func(Env) string
		want     string
		warnPart string
	}{
		{"bad int", map[string]string{"FORGE_WEB_TIMEOUT_SECONDS": "abc"}, func(e Env) string { return strconv.Itoa(e.WebTimeoutSeconds) }, "20", "FORGE_WEB_TIMEOUT_SECONDS"},
		{"timeout low", map[string]string{"FORGE_WEB_TIMEOUT_SECONDS": "0"}, func(e Env) string { return strconv.Itoa(e.WebTimeoutSeconds) }, "1", "FORGE_WEB_TIMEOUT_SECONDS"},
		{"timeout high", map[string]string{"FORGE_WEB_TIMEOUT_SECONDS": "99999"}, func(e Env) string { return strconv.Itoa(e.WebTimeoutSeconds) }, "300", "FORGE_WEB_TIMEOUT_SECONDS"},
		{"max bytes low", map[string]string{"FORGE_WEB_MAX_BYTES": "10"}, func(e Env) string { return strconv.Itoa(e.WebMaxBytes) }, "1024", "FORGE_WEB_MAX_BYTES"},
		{"max bytes high", map[string]string{"FORGE_WEB_MAX_BYTES": "999999999"}, func(e Env) string { return strconv.Itoa(e.WebMaxBytes) }, "20000000", "FORGE_WEB_MAX_BYTES"},
		{"bad max bytes", map[string]string{"FORGE_WEB_MAX_BYTES": "lots"}, func(e Env) string { return strconv.Itoa(e.WebMaxBytes) }, "2000000", "FORGE_WEB_MAX_BYTES"},
		{"shell inline cap low", map[string]string{"FORGE_SHELL_INLINE_OUTPUT_BYTES": "1"}, func(e Env) string { return strconv.Itoa(e.ShellInlineOutputBytes) }, "1024", "FORGE_SHELL_INLINE_OUTPUT_BYTES"},
		{"shell hard cap high", map[string]string{"FORGE_SHELL_HARD_OUTPUT_BYTES": "999999999"}, func(e Env) string { return strconv.Itoa(e.ShellHardOutputBytes) }, "52428800", "FORGE_SHELL_HARD_OUTPUT_BYTES"},
		{"shell stale threshold invalid", map[string]string{"FORGE_SHELL_STALE_READ_THRESHOLD": "nope"}, func(e Env) string { return strconv.Itoa(e.ShellStaleReadThreshold) }, "3", "FORGE_SHELL_STALE_READ_THRESHOLD"},
		{"hsts negative", map[string]string{"FORGE_SECURITY_HEADERS_HSTS_MAX_AGE": "-5"}, func(e Env) string { return strconv.Itoa(e.SecurityHeadersHSTSMaxAge) }, "0", "FORGE_SECURITY_HEADERS_HSTS_MAX_AGE"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, allEnvVars...)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			e := LoadEnv()
			if got := tc.got(e); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			warns := strings.Join(e.Warnings(), "\n")
			if !strings.Contains(warns, tc.warnPart) {
				t.Fatalf("warnings %q do not mention %q", warns, tc.warnPart)
			}
		})
	}
}

func TestEnvRedactedSecretsNeverLeak(t *testing.T) {
	unsetEnv(t, allEnvVars...)
	secrets := map[string]string{
		"FORGE_SHODAN_API_KEY":   "shodan-SECRET-0000000001",
		"FORGE_HIBP_API_KEY":     "hibp-SECRET-0000000002",
		"FORGE_DEHASHED_API_KEY": "dehashed-SECRET-0000000003",
		"FORGE_URLSCAN_API_KEY":  "urlscan-SECRET-0000000004",
		"FORGE_GITHUB_TOKEN":     "github-SECRET-0000000005",
		"FORGE_GITLAB_TOKEN":     "gitlab-SECRET-0000000006",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}

	e := LoadEnv()
	red := e.Redacted()
	for k, v := range secrets {
		got := red[k]
		if strings.Contains(got, v) || strings.Contains(got, "SECRET") {
			t.Fatalf("%s leaked raw value in redacted output %q", k, got)
		}
		want := v[:4] + "..." + v[len(v)-2:]
		if got != want {
			t.Fatalf("%s redacted = %q, want %q", k, got, want)
		}
	}
	if warns := strings.Join(e.Warnings(), "\n"); strings.Contains(warns, "SECRET") {
		t.Fatalf("warning leaked a secret: %q", warns)
	}

	unsetEnv(t, allEnvVars...)
	empty := LoadEnv().Redacted()
	for k := range secrets {
		if empty[k] != "unset" {
			t.Fatalf("%s empty redacted = %q, want \"unset\"", k, empty[k])
		}
	}

	t.Setenv("FORGE_GITHUB_TOKEN", "short")
	if got := LoadEnv().Redacted()["FORGE_GITHUB_TOKEN"]; got != "set" {
		t.Fatalf("short secret redacted = %q, want \"set\"", got)
	}

	t.Setenv("FORGE_GITHUB_TOKEN", "abcdefghXY")
	if got := LoadEnv().Redacted()["FORGE_GITHUB_TOKEN"]; got != "abcd...XY" {
		t.Fatalf("redacted = %q, want \"abcd...XY\"", got)
	}
}

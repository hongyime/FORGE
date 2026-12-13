package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"forge/server/feedsources"
)

const (
	feedSourceNVDURLEnv            = "FORGE_NVD_URL"
	feedSourceKEVURLEnv            = "FORGE_KEV_URL"
	feedSourceEPSSURLEnv           = "FORGE_EPSS_URL"
	feedSourceExploitDBURLEnv      = "FORGE_EXPLOITDB_URL"
	feedSourceRapid7URLEnv         = "FORGE_RAPID7_URL"
	feedSourceGitHubAdvisoryURLEnv = "FORGE_GITHUB_ADVISORY_URL"

	feedSourceNVDURLDefault            = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	feedSourceKEVURLDefault            = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	feedSourceEPSSURLDefault           = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	feedSourceExploitDBURLDefault      = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
	feedSourceRapid7URLDefault         = "https://vuln-db.rapid7.com/api/v1/vulnerabilities"
	feedSourceGitHubAdvisoryURLDefault = "https://api.github.com/advisories"

	discoverySourcesMinMinutes = 60
)

// feedSourceRunner is one external ingestion step. A failure is isolated: the
// pass logs the hashed source name and continues with the remaining runners.
type feedSourceRunner struct {
	Name string
	Run  func(context.Context, int64) (candidates, dropped, promoted int, err error)
}

func feedSourceURL(env, def string) string {
	if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
		return raw
	}
	return def
}

func discoverySourcesInterval() time.Duration {
	minutes := campaignCfg().DiscoverySourcesIntervalMinutes
	if minutes <= 0 {
		minutes = 1440
	}
	if minutes < discoverySourcesMinMinutes {
		minutes = discoverySourcesMinMinutes
	}
	return time.Duration(minutes) * time.Minute
}

// feedSourceRunners is the production list for the six external sources. Tests
// override it through feedSourceRunnersOverride.
func (s *Server) feedSourceRunners() []feedSourceRunner {
	if s != nil && s.feedSourceRunnersOverride != nil {
		return s.feedSourceRunnersOverride
	}
	cfg := campaignCfg()
	client := feedsources.NewClient()
	client.MaxPages = cfg.NVDMaxPages
	return []feedSourceRunner{
		{"nvd", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestFeedsource(ctx, taskID, "nvd", feedSourceURL(feedSourceNVDURLEnv, feedSourceNVDURLDefault), client)
			return n, 0, 0, err
		}},
		{"kev", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestFeedsource(ctx, taskID, "kev", feedSourceURL(feedSourceKEVURLEnv, feedSourceKEVURLDefault), client)
			return n, 0, 0, err
		}},
		{"epss", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestFeedsource(ctx, taskID, "epss", feedSourceURL(feedSourceEPSSURLEnv, feedSourceEPSSURLDefault), client)
			return n, 0, 0, err
		}},
		{"exploitdb", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestExploitDB(ctx, taskID)
			return n, n, 0, err
		}},
		{"rapid7", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestRapid7(ctx, taskID)
			return n, n, 0, err
		}},
		{"github_advisory", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestGitHubAdvisories(ctx, taskID)
			return n, n, 0, err
		}},
		{"rss", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestRSS(ctx, taskID)
			return n, n, 0, err
		}},
		{"urlscan", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestUrlscan(ctx, taskID)
			return n, 0, n, err
		}},
		{"nuclei-templates", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestNucleiTemplates(ctx, taskID)
			return n, 0, 0, err
		}},
		{"fofa-cidr", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestFofaCIDR(ctx, taskID)
			return n, 0, n, err
		}},
		{"shodan-cidr", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestShodanCIDR(ctx, taskID)
			return n, 0, n, err
		}},
		// selfscan-cidr is decoupled into its own loop (selfscanLoop below):
		// a long prescan must not block the remaining sources in this pass.
		{"kev-prioritize", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestKEVPrioritize(ctx, taskID)
			return n, 0, 0, err
		}},
		{"cve-discovery", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestCVEDiscovery(ctx, taskID)
			return n, 0, n, err
		}},
		{"neighborhood-expansion", func(ctx context.Context, taskID int64) (int, int, int, error) {
			n, err := s.ingestNeighborhood(ctx, taskID)
			return n, n, 0, err
		}},
	}
}

// feedSourcesPass runs every source once. One source's failure never stops the
// others; the source name is logged hashed (no keys or targets).
func (s *Server) feedSourcesPass(ctx context.Context, taskID int64) {
	for _, runner := range s.feedSourceRunners() {
		if err := ctx.Err(); err != nil {
			return
		}
		candidates, dropped, promoted, runErr := runner.Run(ctx, taskID)
		if s != nil && s.m != nil {
			_ = s.m.recordDiscoveryCounters(taskID, runner.Name, candidates, dropped, promoted)
		}
		if runErr != nil {
			log.Printf("[feedsources] %s failed: hash=%s err=%s",
				runner.Name, discoveryMetricKey(runner.Name), boundRecipeText(runErr.Error(), 200))
		}
	}
}

// feedSourcesTick performs one campaign-gated pass.
func (s *Server) feedSourcesTick(ctx context.Context) int {
	if !s.campaignEnabled() {
		return 0
	}
	s.feedSourcesPass(ctx, s.feedSourceTaskID())
	return len(s.feedSourceRunners())
}

func (s *Server) feedSourceTaskID() int64 {
	if s == nil || s.m == nil {
		return 0
	}
	if task := s.m.ActiveTask(); task != nil {
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			return id
		}
	}
	return 0
}

func (s *Server) feedSourcesLoop(ctx context.Context) {
	ticker := time.NewTicker(discoverySourcesInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.feedSourcesTick(ctx)
		}
	}
}

const selfscanIntervalEnv = "FORGE_SELFSCAN_INTERVAL_MINUTES"

func selfscanInterval() time.Duration {
	minutes := 60
	if raw := strings.TrimSpace(os.Getenv(selfscanIntervalEnv)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			minutes = n
		}
	}
	return time.Duration(minutes) * time.Minute
}

// selfscanTick performs one campaign-gated selfscan cycle and accounting.
func (s *Server) selfscanTick(ctx context.Context) int {
	if !s.campaignEnabled() {
		return 0
	}
	taskID := s.feedSourceTaskID()
	n, err := s.ingestSelfscanCIDR(ctx, taskID)
	if s != nil && s.m != nil {
		_ = s.m.recordDiscoveryCounters(taskID, "selfscan-cidr", n, 0, n)
	}
	if err != nil {
		log.Printf("[feedsources] %s failed: hash=%s err=%s",
			"selfscan-cidr", discoveryMetricKey("selfscan-cidr"), boundRecipeText(err.Error(), 200))
	}
	return n
}

// selfscanLoop walks the attested scope on its own ticker, independent of
// the daily feed-sources pass. The first cycle runs immediately so a
// restart does not defer hunting by a full interval; long cycles simply
// delay the next tick (the ticker drops missed beats).
func (s *Server) selfscanLoop(ctx context.Context) {
	s.selfscanTick(ctx)
	ticker := time.NewTicker(selfscanInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.selfscanTick(ctx)
		}
	}
}

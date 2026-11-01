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
	feedSourceNVDURLEnv  = "FORGE_NVD_URL"
	feedSourceKEVURLEnv  = "FORGE_KEV_URL"
	feedSourceEPSSURLEnv = "FORGE_EPSS_URL"

	feedSourceNVDURLDefault  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	feedSourceKEVURLDefault  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	feedSourceEPSSURLDefault = "https://epss.cyentia.com/epss_scores-current.csv.gz"

	discoverySourcesMinMinutes = 60
)

// feedSourceRunner is one external ingestion step. A failure is isolated: the
// pass logs the hashed source name and continues with the remaining runners.
type feedSourceRunner struct {
	Name string
	Run  func(context.Context, int64) error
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
		{"nvd", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestFeedsource(ctx, taskID, "nvd", feedSourceURL(feedSourceNVDURLEnv, feedSourceNVDURLDefault), client)
			return err
		}},
		{"kev", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestFeedsource(ctx, taskID, "kev", feedSourceURL(feedSourceKEVURLEnv, feedSourceKEVURLDefault), client)
			return err
		}},
		{"epss", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestFeedsource(ctx, taskID, "epss", feedSourceURL(feedSourceEPSSURLEnv, feedSourceEPSSURLDefault), client)
			return err
		}},
		{"rss", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestRSS(ctx, taskID)
			return err
		}},
		{"urlscan", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestUrlscan(ctx, taskID)
			return err
		}},
		{"nuclei-templates", func(ctx context.Context, taskID int64) error {
			_, err := s.ingestNucleiTemplates(ctx, taskID)
			return err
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
		if err := runner.Run(ctx, taskID); err != nil {
			log.Printf("[feedsources] %s failed: hash=%s err=%s",
				runner.Name, discoveryMetricKey(runner.Name), boundRecipeText(err.Error(), 200))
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

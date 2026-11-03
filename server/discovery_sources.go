package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"forge/config"
	"forge/server/connectors"
	"forge/server/feedsources"
)

const (
	rssFeedsEnv           = "FORGE_RSS_FEEDS"
	urlscanKeyEnv         = "FORGE_URLSCAN_API_KEY"
	urlscanBaseURLEnv     = "FORGE_URLSCAN_BASE_URL"
	nucleiTemplatesDirEnv = "FORGE_NUCLEI_TEMPLATES_DIR"

	rssMaxEntries        = 50
	urlscanMaxHosts      = 100
	nucleiMaxTemplateSet = 500

	rssCursorPrefix      = "rss:cursor:"
	urlscanCursorKey     = "urlscan:cursor"
	nucleiCursorStateKey = "nuclei_templates:cursor"

	// CIDRDiscovery limits per source per cycle.
	fofaCIDRMaxHosts   = 200
	shodanCIDRMaxHosts = 200
)

func (s *Server) discoveryFeedClient() *feedsources.Client {
	if s != nil && s.feedClient != nil {
		return s.feedClient
	}
	return feedsources.NewClient()
}

// ingestRSS reads the configured security feeds and records every entry as an
// observation. Entries never become targets here; the cursor keeps a restart
// from re-processing the same entries.
func (s *Server) ingestRSS(ctx context.Context, taskID int64) (int, error) {
	raw := strings.TrimSpace(campaignCfg().RSSFeeds)
	if raw == "" || s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	client := s.discoveryFeedClient()
	total := 0
	for _, feed := range strings.Split(raw, ",") {
		feed = strings.TrimSpace(feed)
		if feed == "" {
			continue
		}
		cursorKey := rssCursorPrefix + hashFeedTarget(feed)
		cursor, _ := s.m.pg.GetSchedState(cursorKey)
		var entries []feedsources.RSSEntry
		if _, err := client.FetchRSS(ctx, feed, rssMaxEntries, func(e feedsources.RSSEntry) error {
			entries = append(entries, e)
			return nil
		}); err != nil {
			s.recordFeedsourceFailure(taskID, "rss", err)
			continue
		}
		for _, entry := range entries {
			key := hashFeedTarget(entry.Link + "\x00" + entry.Title)
			if cursor != "" && key == cursor {
				break
			}
			s.recordFeedClassEvent(taskID, entry.Link, feedClassEvent{
				Kind: "feed_entry", Class: feedClassObservation, Source: "rss",
				Provenance: "security_feed", Status: "dropped", Reason: "observation_only",
			})
			total++
		}
		if len(entries) > 0 {
			newest := hashFeedTarget(entries[0].Link + "\x00" + entries[0].Title)
			_ = s.m.pg.SetSchedState(cursorKey, newest)
		}
	}
	return total, nil
}

// ingestUrlscan reads urlscan results for the configured key and promotes only
// hosts linked to a known asset. The key is never logged or stored.
func (s *Server) ingestUrlscan(ctx context.Context, taskID int64) (int, error) {
	key := strings.TrimSpace(campaignCfg().URLScanAPIKey)
	if key == "" || s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	base := strings.TrimSpace(os.Getenv(urlscanBaseURLEnv))
	if base == "" {
		base = "https://urlscan.io/api/v1/search/"
	}
	var hosts []feedsources.UrlscanHost
	client := s.discoveryFeedClient()
	if _, err := client.FetchUrlscan(ctx, base, key, urlscanMaxHosts, func(h feedsources.UrlscanHost) error {
		hosts = append(hosts, h)
		return nil
	}); err != nil {
		s.recordFeedsourceFailure(taskID, "urlscan", err)
		return 0, err
	}
	cursor, _ := s.m.pg.GetSchedState(urlscanCursorKey)
	promoted := 0
	for _, host := range hosts {
		if cursor != "" && host.UUID == cursor {
			break
		}
		ok, err := s.enqueueUrlscanObservation(taskID, host.Host)
		if err != nil {
			continue
		}
		if ok {
			promoted++
		}
	}
	if len(hosts) > 0 {
		_ = s.m.pg.SetSchedState(urlscanCursorKey, hosts[0].UUID)
	}
	return promoted, nil
}

// ingestNucleiTemplates records local template metadata (id/tags) as threat
// intel enrichment. Template metadata is never a target.
func (s *Server) ingestNucleiTemplates(ctx context.Context, taskID int64) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	dir := strings.TrimSpace(os.Getenv(nucleiTemplatesDirEnv))
	if dir == "" {
		dir = filepath.Join(skillsDir(), "nuclei-templates")
	}
	var files []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, path)
		}
		return nil
	})
	sort.Strings(files)
	cursor, _ := s.m.pg.GetSchedState(nucleiCursorStateKey)
	count := 0
	last := cursor
	for _, path := range files {
		if count >= nucleiMaxTemplateSet {
			break
		}
		name := filepath.Base(path)
		if cursor != "" && name <= cursor {
			continue
		}
		id, tags := readTemplateMetadata(path)
		if id == "" {
			continue
		}
		s.recordFeedClassEvent(taskID, id, feedClassEvent{
			Kind: "nuclei_template", Class: feedClassThreatIntel, Source: "nuclei-templates",
			Provenance: "local_template_store", Status: "stored", Reason: "metadata_only",
			Extra: map[string]string{"template_id": id, "tags": tags},
		})
		count++
		last = name
	}
	if last != "" {
		_ = s.m.pg.SetSchedState(nucleiCursorStateKey, last)
	}
	return count, nil
}

func readTemplateMetadata(path string) (id, tags string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "id:") && id == "" {
			id = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		}
		if strings.HasPrefix(line, "tags:") && tags == "" {
			tags = strings.TrimSpace(strings.TrimPrefix(line, "tags:"))
		}
		if id != "" && tags != "" {
			break
		}
	}
	return id, tags
}

// ingestFofaCIDR queries FOFA for hosts within the configured CIDR ranges and
// enqueues results as asset_inventory targets. CIDRs are set via the campaign
// config key fofa_cidrs (comma-separated). Requires FORGE_FOFA_EMAIL and
// FORGE_FOFA_API_KEY. Each CIDR is queried once per cycle; results are
// de-duplicated by the target-lease mechanism.
func (s *Server) ingestFofaCIDR(ctx context.Context, taskID int64) (int, error) {
	cidrs := parseCIDRList(campaignCfg().FofaCIDRs)
	if len(cidrs) == 0 {
		return 0, nil
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	env := config.LoadEnv()
	reg := connectors.NewRegistry(env)
	c, ok := reg.Get("fofa")
	if !ok || !c.Configured() {
		return 0, nil
	}
	total := 0
	for _, cidr := range cidrs {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := c.Lookup(ctx, cidr)
		if err != nil {
			s.recordFeedsourceFailure(taskID, "fofa-cidr", fmt.Errorf("%s: %w", cidr, err))
			continue
		}
		for _, v := range res.Values {
			host, kind, err := normalizeIntakeTarget(v)
			if err != nil || host == "" {
				continue
			}
			ok, enqErr := s.enqueueFeedItem(taskID, feedItem{
				Target:     host,
				Kind:       kind,
				Class:      feedClassAssetInventory,
				Source:     "fofa-cidr",
				Provenance: "cidr_scan",
			})
			if enqErr != nil {
				continue
			}
			if ok {
				total++
				if total >= fofaCIDRMaxHosts {
					return total, nil
				}
			}
		}
	}
	return total, nil
}

// ingestShodanCIDR queries Shodan for hosts within the configured CIDR ranges
// and enqueues results as asset_inventory targets. CIDRs are set via the campaign
// config key shodan_cidrs (comma-separated). Requires FORGE_SHODAN_API_KEY.
func (s *Server) ingestShodanCIDR(ctx context.Context, taskID int64) (int, error) {
	cidrs := parseCIDRList(campaignCfg().ShodanCIDRs)
	if len(cidrs) == 0 {
		return 0, nil
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	env := config.LoadEnv()
	reg := connectors.NewRegistry(env)
	c, ok := reg.Get("shodan")
	if !ok || !c.Configured() {
		return 0, nil
	}
	total := 0
	for _, cidr := range cidrs {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := c.Lookup(ctx, cidr)
		if err != nil {
			s.recordFeedsourceFailure(taskID, "shodan-cidr", fmt.Errorf("%s: %w", cidr, err))
			continue
		}
		for _, v := range res.Values {
			host, kind, err := normalizeIntakeTarget(v)
			if err != nil || host == "" {
				continue
			}
			ok, enqErr := s.enqueueFeedItem(taskID, feedItem{
				Target:     host,
				Kind:       kind,
				Class:      feedClassAssetInventory,
				Source:     "shodan-cidr",
				Provenance: "cidr_scan",
			})
			if enqErr != nil {
				continue
			}
			if ok {
				total++
				if total >= shodanCIDRMaxHosts {
					return total, nil
				}
			}
		}
	}
	return total, nil
}

// ingestKEVPrioritize re-orders pending feed targets by KEV/EPSS relevance.
// It looks up recent KEV CVEs from the event log, cross-references with EPSS
// scores, and persists a prioritized queue in scheduler_state. No new targets
// are added; this only affects future scheduler picks.
func (s *Server) ingestKEVPrioritize(ctx context.Context, taskID int64) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	// Gather KEV and EPSS events from autopilot_events.details_json.
	// KEV records have source='kev'; EPSS records have source='epss' and epss field.
	rows, err := s.m.pg.Query(`
		SELECT details_json
		FROM autopilot_events
		WHERE action='feed_class'
		  AND details_json->>'class'='threat_intel'
		  AND details_json->>'source' IN ('kev','epss')
		  AND details_json->>'kind'='cve'
		ORDER BY id DESC
		LIMIT 20000`)
	if err != nil {
		s.recordFeedsourceFailure(taskID, "kev-prioritize", err)
		return 0, err
	}
	defer rows.Close()

	type cveMeta struct {
		cve       string
		kev       bool
		epss      float64
		cvss      float64
		published string
	}
	byCVE := make(map[string]*cveMeta)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var ev feedClassEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			continue
		}
		cve := ev.Extra["cve"]
		if cve == "" {
			continue
		}
		meta := byCVE[cve]
		if meta == nil {
			meta = &cveMeta{cve: cve}
			byCVE[cve] = meta
		}
		if ev.Extra["kev"] == "true" {
			meta.kev = true
		}
		if epssStr := ev.Extra["epss"]; epssStr != "" {
			if v, err := strconv.ParseFloat(epssStr, 64); err == nil {
				meta.epss = v
			}
		}
		if sev := ev.Extra["severity"]; sev != "" {
			// Parse CVSS from severity string like "HIGH 7.5" or just "7.5".
			if v, err := strconv.ParseFloat(sev, 64); err == nil {
				meta.cvss = v
			} else {
				// Try extracting trailing number.
				parts := strings.Fields(sev)
				for i := len(parts) - 1; i >= 0; i-- {
					if v, err := strconv.ParseFloat(parts[i], 64); err == nil {
						meta.cvss = v
						break
					}
				}
			}
		}
		if pub := ev.Extra["published"]; pub != "" {
			meta.published = pub
		}
	}
	if err := rows.Err(); err != nil {
		s.recordFeedsourceFailure(taskID, "kev-prioritize", err)
		return 0, err
	}

	// Score formula: epss * (2.0 if KEV else 1.0) * (1.0 + cvss/40) * (1.2 if fresh else 1.0)
	// Fresh = published within 30 days.
	now := time.Now()
	type scoredCVE struct {
		cve   string
		score float64
	}
	var scored []scoredCVE
	for cve, meta := range byCVE {
		if !meta.kev && meta.epss == 0 {
			continue // Skip non-KEV, zero-EPSS entries.
		}
		score := meta.epss
		if meta.kev {
			score *= 2.0
		}
		score *= (1.0 + meta.cvss/40.0)
		if meta.published != "" {
			if t, err := time.Parse("2006-01-02", meta.published); err == nil {
				if now.Sub(t) < 30*24*time.Hour {
					score *= 1.2
				}
			}
		}
		scored = append(scored, scoredCVE{cve: cve, score: score})
		// Persist per-CVE score for downstream consumers.
		_ = s.m.pg.SetSchedState("kev:score:"+hashFeedTarget(cve), fmt.Sprintf("%.6f", score))
	}
	sort.Slice(scored, func(i, j int) bool { return scored[i].score > scored[j].score })

	// Cap at configured limit (default 50).
	limit := config.LoadEnv().KEVQueryLimit
	if limit <= 0 {
		limit = 50
	}
	if len(scored) > limit {
		scored = scored[:limit]
	}
	if len(scored) == 0 {
		return 0, nil
	}

	// Persist queue as JSON array of CVE IDs.
	cveList := make([]string, len(scored))
	for i, s := range scored {
		cveList[i] = s.cve
	}
	queueJSON, _ := json.Marshal(cveList)
	_ = s.m.pg.SetSchedState("kev:queue", string(queueJSON))

	// Hot tier = top 50 (or less if fewer scored).
	hotN := 50
	if len(scored) < hotN {
		hotN = len(scored)
	}
	hotList := make([]string, hotN)
	for i := 0; i < hotN; i++ {
		hotList[i] = scored[i].cve
	}
	hotJSON, _ := json.Marshal(hotList)
	_ = s.m.pg.SetSchedState("kev:hot-tier", string(hotJSON))

	return len(scored), nil
}

// parseCIDRList splits a comma-separated CIDR/IP list and validates each entry.
func parseCIDRList(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		// Accept bare IPs and CIDR notation.
		if strings.Contains(s, "/") {
			if _, _, err := net.ParseCIDR(s); err != nil {
				continue
			}
		} else if net.ParseIP(s) == nil {
			continue
		}
		out = append(out, s)
	}
	return out
}

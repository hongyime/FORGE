package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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

// ingestExploitDB fetches Exploit-DB entries and records them as threat intel.
func (s *Server) ingestExploitDB(ctx context.Context, taskID int64) (int, error) {
	url := feedSourceURL(feedSourceExploitDBURLEnv, feedSourceExploitDBURLDefault)
	return s.ingestFeedsource(ctx, taskID, "exploitdb", url, s.discoveryFeedClient())
}

// ingestRapid7 fetches Rapid7 vulnerabilities and records them as threat intel.
func (s *Server) ingestRapid7(ctx context.Context, taskID int64) (int, error) {
	url := feedSourceURL(feedSourceRapid7URLEnv, feedSourceRapid7URLDefault)
	return s.ingestFeedsource(ctx, taskID, "rapid7", url, s.discoveryFeedClient())
}

// ingestGitHubAdvisories fetches GitHub Security Advisories and records them as threat intel.
func (s *Server) ingestGitHubAdvisories(ctx context.Context, taskID int64) (int, error) {
	url := feedSourceURL(feedSourceGitHubAdvisoryURLEnv, feedSourceGitHubAdvisoryURLDefault)
	return s.ingestFeedsource(ctx, taskID, "github_advisory", url, s.discoveryFeedClient())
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
		  AND details_json->>'kind' IN ('cve','threat_intel')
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
		due       string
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
		if due := ev.Extra["due_date"]; due != "" {
			meta.due = due
		}
	}
	if err := rows.Err(); err != nil {
		s.recordFeedsourceFailure(taskID, "kev-prioritize", err)
		return 0, err
	}

	// Merge the full-file EPSS score blob (all ~426k rows) over the event
	// carry-over above: every KEV CVE now has a real EPSS score, not just
	// the first 5000 file rows the old cap let through.
	if raw, err := s.m.pg.GetSchedState(epssScoresStateKey); err == nil && strings.TrimSpace(raw) != "" {
		var scores map[string]float64
		if json.Unmarshal([]byte(raw), &scores) == nil {
			for cve, score := range scores {
				meta := byCVE[cve]
				if meta == nil {
					meta = &cveMeta{cve: cve}
					byCVE[cve] = meta
				}
				meta.epss = score
			}
		}
	}

	// Score formula: epss * (2.0 if KEV else 1.0) * (1.0 + cvss/40) * (1.2 if fresh else 1.0)
	// Fresh = published within 30 days.
	now := time.Now()
	type scoredCVE struct {
		cve   string
		score float64
		kev   bool
		due   string
	}
	var scored []scoredCVE
	for cve, meta := range byCVE {
		if !meta.kev && meta.epss == 0 {
			continue // Skip non-KEV, zero-EPSS entries.
		}
		fresh := 1.0
		if meta.published != "" {
			if t, err := time.Parse("2006-01-02", meta.published); err == nil && now.Sub(t) < 30*24*time.Hour {
				fresh = 1.2
			}
		}
		score := meta.epss
		if meta.kev {
			score *= 2.0
		}
		score *= (1.0 + meta.cvss/40.0) * fresh
		if meta.kev && meta.epss == 0 {
			// No EPSS row (blob missing/stale): rank by CVSS at epsilon
			// scale instead of a flat 0 that buries them under EPSS-only
			// entries when the queue is truncated.
			score = 1e-7 * (1.0 + meta.cvss/40.0) * fresh
		}
		scored = append(scored, scoredCVE{cve: cve, score: score, kev: meta.kev, due: meta.due})
	}
	// KEV entries first (this queue feeds selfscan's "what to hunt"), then
	// EPSS-only fill; score breaks ties within each class. Equal scores
	// (the no-EPSS/no-CVSS epsilon tier) fall back to CISA due date, overdue
	// first, then CVE id for determinism.
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].kev != scored[j].kev {
			return scored[i].kev
		}
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].due != scored[j].due {
			if scored[i].due == "" {
				return false
			}
			if scored[j].due == "" {
				return true
			}
			return scored[i].due < scored[j].due
		}
		return scored[i].cve < scored[j].cve
	})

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

	// Persist per-CVE scores for the surviving queue only (the full scored
	// set can be ~426k entries now that every EPSS row merges in).
	for _, entry := range scored {
		_ = s.m.pg.SetSchedState("kev:score:"+hashFeedTarget(entry.cve), fmt.Sprintf("%.6f", entry.score))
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

// ingestCVEDiscovery queries FOFA and Shodan for CVEs due for rescan, collects
// matching hosts, and enqueues them for neighborhood expansion. The query
// variants are derived from the CVE ID; future versions may incorporate nuclei
// template tags and NVD CPE data.
func (s *Server) ingestCVEDiscovery(ctx context.Context, taskID int64) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}

	// Read the prioritized CVE queue.
	queueJSON, _ := s.m.pg.GetSchedState("kev:queue")
	if queueJSON == "" {
		return 0, nil
	}
	var cves []string
	if err := json.Unmarshal([]byte(queueJSON), &cves); err != nil {
		return 0, nil
	}
	if len(cves) == 0 {
		return 0, nil
	}

	// Read hot-tier for rescan interval decision.
	hotJSON, _ := s.m.pg.GetSchedState("kev:hot-tier")
	var hotTier []string
	_ = json.Unmarshal([]byte(hotJSON), &hotTier)
	hotSet := make(map[string]struct{})
	for _, c := range hotTier {
		hotSet[c] = struct{}{}
	}

	env := config.LoadEnv()
	hotDays := env.CVEHotRescanDays
	if hotDays <= 0 {
		hotDays = 7
	}
	warmDays := env.CVEWarmRescanDays
	if warmDays <= 0 {
		warmDays = 30
	}

	reg := connectors.NewRegistry(env)
	fofaConn, hasFofa := reg.Get("fofa")
	shodanConn, hasShodan := reg.Get("shodan")
	if !hasFofa && !hasShodan {
		return 0, nil
	}

	now := time.Now()
	total := 0
	batch := env.ExpandBatchSize
	if batch <= 0 {
		batch = 20
	}

	for _, cve := range cves {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// Check rescan interval.
		rescanDays := warmDays
		if _, isHot := hotSet[cve]; isHot {
			rescanDays = hotDays
		}
		queriedAt, _ := s.m.pg.GetSchedState("kev:queried-at:" + hashFeedTarget(cve))
		if queriedAt != "" {
			if t, err := time.Parse(time.RFC3339, queriedAt); err == nil {
				if now.Sub(t) < time.Duration(rescanDays)*24*time.Hour {
					continue // Not due yet.
				}
			}
		}

		// Derive query variants: simple CVE lookup.
		// Future: incorporate nuclei template tags + NVD CPE for richer queries.
		queries := []string{
			fmt.Sprintf(`cve:"%s"`, cve),
			fmt.Sprintf(`vuln:"%s"`, cve),
		}

		var hosts []string
		if hasFofa && fofaConn.Configured() {
			for _, q := range queries {
				res, err := fofaConn.LookupQuery(ctx, q)
				if err != nil {
					continue
				}
				for _, v := range res.Values {
					host, _, err := net.SplitHostPort(v)
					if err != nil {
						host = v // Not host:port.
					}
					if net.ParseIP(host) != nil {
						hosts = append(hosts, host)
					}
				}
			}
		}
		if hasShodan && shodanConn.Configured() {
			for _, q := range queries {
				res, err := shodanConn.LookupQuery(ctx, q)
				if err != nil {
					continue
				}
				for _, v := range res.Values {
					host, _, err := net.SplitHostPort(v)
					if err != nil {
						host = v
					}
					if net.ParseIP(host) != nil {
						hosts = append(hosts, host)
					}
				}
			}
		}

		// Dedupe hosts.
		seen := make(map[string]struct{})
		var unique []string
		for _, h := range hosts {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				unique = append(unique, h)
			}
		}

		if len(unique) == 0 {
			continue
		}

		// Enqueue for neighborhood expansion.
		expandKey := "expand:queue:" + hashFeedTarget(cve)
		expandJSON, _ := json.Marshal(unique)
		_ = s.m.pg.SetSchedState(expandKey, string(expandJSON))

		// Record query timestamp.
		_ = s.m.pg.SetSchedState("kev:queried-at:"+hashFeedTarget(cve), now.Format(time.RFC3339))

		// Record result count for observability.
		_ = s.m.pg.SetSchedState("kev:result-count:"+hashFeedTarget(cve), fmt.Sprintf("%d", len(unique)))

		// Store query variants for debugging.
		variantsJSON, _ := json.Marshal(queries)
		_ = s.m.pg.SetSchedState("kev:query-variants:"+hashFeedTarget(cve), string(variantsJSON))

		total += len(unique)
		if total >= batch {
			break // One batch per cycle.
		}
	}

	return total, nil
}

// ingestNeighborhood reads seed IPs from expand:queue:* keys, runs masscan on
// /24 subnets, upgrades to /16 if >5 IPs from same org, runs parallel nmap
// service detection, then nuclei on discovered services. Enqueues results as
// targets.
func (s *Server) ingestNeighborhood(ctx context.Context, taskID int64) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}

	// Find all expand:queue:* keys with pending seeds.
	// We scan scheduler_state for keys matching the pattern.
	rows, err := s.m.pg.Query(`
		SELECT key, value FROM scheduler_state
		WHERE key LIKE 'expand:queue:%' AND value IS NOT NULL AND value != '[]'`)
	if err != nil {
		s.recordFeedsourceFailure(taskID, "neighborhood", err)
		return 0, err
	}
	defer rows.Close()

	type seedBatch struct {
		key   string
		ips   []string
		cveID string // extracted from key hash (for observability)
	}
	var batches []seedBatch
	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			continue
		}
		var ips []string
		if err := json.Unmarshal([]byte(val), &ips); err != nil {
			continue
		}
		if len(ips) == 0 {
			continue
		}
		// Extract CVE ID from key for logging (hash -> unknown).
		batches = append(batches, seedBatch{key: key, ips: ips})
	}
	if err := rows.Err(); err != nil {
		s.recordFeedsourceFailure(taskID, "neighborhood", err)
		return 0, err
	}
	if len(batches) == 0 {
		return 0, nil
	}

	// Collect all /24 subnets from seeds.
	subnetSeeds := make(map[string][]string) // subnet -> seed IPs
	for _, batch := range batches {
		for _, ip := range batch.ips {
			parsed := net.ParseIP(ip)
			if parsed == nil {
				continue
			}
			// Get /24 subnet.
			ip4 := parsed.To4()
			if ip4 == nil {
				continue // Skip IPv6 for now.
			}
			ip4[3] = 0 // Zero out last octet.
			subnet := fmt.Sprintf("%s/24", ip4.String())
			subnetSeeds[subnet] = append(subnetSeeds[subnet], ip)
		}
	}

	// Run masscan on each /24.
	var discovered []neighborhoodHost
	masscanPath, err := exec.LookPath("masscan")
	if err != nil {
		s.recordFeedsourceFailure(taskID, "neighborhood", err)
		return 0, err
	}

	for subnet := range subnetSeeds {
		if err := ctx.Err(); err != nil {
			return len(discovered), err
		}
		// masscan -p1-65535 --rate=1000 <subnet>
		cmd := exec.CommandContext(ctx, masscanPath, "-p1-65535", "--rate=1000", subnet)
		output, err := cmd.Output()
		if err != nil {
			if ctx.Err() != nil {
				return len(discovered), ctx.Err()
			}
			s.recordFeedsourceFailure(taskID, "neighborhood", fmt.Errorf("masscan %s: %w", subnet, err))
			continue
		}
		// Parse masscan output: "Discovered open port 80/tcp on 192.168.1.1"
		for _, line := range strings.Split(string(output), "\n") {
			if !strings.Contains(line, "Discovered open port") {
				continue
			}
			// Parse: "Discovered open port 80/tcp on 192.168.1.1"
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			portStr := fields[3]
			portParts := strings.Split(portStr, "/")
			if len(portParts) != 2 {
				continue
			}
			port, err := strconv.Atoi(portParts[0])
			if err != nil {
				continue
			}
			ip := fields[5]
			if net.ParseIP(ip) == nil {
				continue
			}
			discovered = append(discovered, neighborhoodHost{ip: ip, port: port})
		}
	}

	// TODO: /16 upgrade if >5 IPs from same org in /24.
	// Use bounded RDAP lookups for the discovered hosts. A /16 expansion is
	// admitted only when one organization owns more than five distinct hosts in
	// the same /24, and at most two /16s are expanded per cycle.
	orgByIP := make(map[string]string)
	orgBySubnet := make(map[string]map[string]struct{})
	for _, host := range discovered {
		if _, seen := orgByIP[host.ip]; seen {
			continue
		}
		org, lookupErr := lookupNeighborhoodOrg(ctx, host.ip)
		if lookupErr != nil || org == "" {
			continue
		}
		orgByIP[host.ip] = org
		ip := net.ParseIP(host.ip).To4()
		if ip == nil {
			continue
		}
		subnet := fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
		if orgBySubnet[subnet] == nil {
			orgBySubnet[subnet] = make(map[string]struct{})
		}
		orgBySubnet[subnet][org+"|"+host.ip] = struct{}{}
	}
	expanded := 0
	for subnet, orgHosts := range orgBySubnet {
		org, count, shouldExpand := denseNeighborhoodOrg(orgHosts)
		if !shouldExpand || expanded >= 2 {
			continue
		}
		log.Printf("[neighborhood] expanding %s to /16: org=%q hosts=%d", subnet, org, count)
		parts := strings.Split(strings.TrimSuffix(subnet, "/24"), ".")
		if len(parts) != 4 {
			continue
		}
		expandedSubnet := strings.Join(parts[:2], ".") + ".0.0/16"
		if _, already := subnetSeeds[expandedSubnet]; already {
			continue
		}
		subnetSeeds[expandedSubnet] = nil
		expanded++
		if output, scanErr := runMasscanSubnet(ctx, masscanPath, expandedSubnet); scanErr == nil {
			discovered = append(discovered, parseMasscanHosts(output)...)
		} else {
			s.recordFeedsourceFailure(taskID, "neighborhood", fmt.Errorf("masscan %s: %w", expandedSubnet, scanErr))
			log.Printf("[neighborhood] /16 expansion failed subnet=%s: %v", expandedSubnet, scanErr)
		}
	}

	// Check subnet rescanning interval.
	subnetRescanDays := 7
	env := config.LoadEnv()
	if d := env.CVEHotRescanDays; d > 0 {
		subnetRescanDays = d
	}

	now := time.Now()
	for subnet := range subnetSeeds {
		subnetKey := "kev:subnet:" + hashFeedTarget(subnet)
		lastScan, _ := s.m.pg.GetSchedState(subnetKey)
		if lastScan != "" {
			if t, err := time.Parse(time.RFC3339, lastScan); err == nil {
				if now.Sub(t) < time.Duration(subnetRescanDays)*24*time.Hour {
					delete(subnetSeeds, subnet) // Skip recently scanned.
				}
			}
		}
	}

	if len(subnetSeeds) == 0 {
		return 0, nil
	}

	// Run parallel nmap service detection.
	nmapPath, err := exec.LookPath("nmap")
	if err != nil {
		s.recordFeedsourceFailure(taskID, "neighborhood", err)
		return 0, err
	}

	nmapResults := scanNeighborhoodHosts(ctx, discovered, env.CIDRNmapParallel, func(ctx context.Context, h neighborhoodHost) ([]byte, error) {
		cmd := exec.CommandContext(ctx, nmapPath, "-sV", "-p"+strconv.Itoa(h.port), h.ip)
		return cmd.Output()
	})

	if len(nmapResults) == 0 {
		return 0, nil
	}

	// Run nuclei on discovered HTTP services.
	nucleiPath, err := exec.LookPath("nuclei")
	if err != nil {
		// Continue without nuclei.
		nucleiPath = ""
	}

	var nucleiFindings []string
	if nucleiPath != "" {
		// Build target list for nuclei (HTTP services).
		var httpTargets []string
		for _, r := range nmapResults {
			if strings.HasPrefix(r.service, "http") || r.port == 80 || r.port == 443 || r.port == 8080 {
				scheme := "http"
				if r.port == 443 || strings.Contains(r.service, "ssl") || strings.Contains(r.service, "https") {
					scheme = "https"
				}
				httpTargets = append(httpTargets, fmt.Sprintf("%s://%s:%d", scheme, r.ip, r.port))
			}
		}
		if len(httpTargets) > 0 {
			// Write targets to temp file.
			tmpFile, err := os.CreateTemp("", "nuclei-targets-*.txt")
			if err == nil {
				for _, t := range httpTargets {
					fmt.Fprintln(tmpFile, t)
				}
				tmpFile.Close()
				defer os.Remove(tmpFile.Name())

				// Run nuclei -l targets.txt -json output.
				cmd := exec.CommandContext(ctx, nucleiPath, "-l", tmpFile.Name(), "-json", "-silent")
				output, err := cmd.Output()
				if err == nil {
					// Parse nuclei JSONL output.
					for _, line := range strings.Split(string(output), "\n") {
						if line == "" {
							continue
						}
						var finding struct {
							TemplateID string `json:"template-id"`
							Host       string `json:"host"`
							Info       struct {
								Severity string `json:"severity"`
							} `json:"info"`
						}
						if err := json.Unmarshal([]byte(line), &finding); err != nil {
							continue
						}
						if finding.Host != "" {
							nucleiFindings = append(nucleiFindings, finding.Host)
						}
					}
				}
			}
		}
	}

	// Enqueue all discovered hosts as targets.
	total := 0
	for _, r := range nmapResults {
		host := fmt.Sprintf("%s:%d", r.ip, r.port)
		ok, err := s.enqueueFeedItem(taskID, feedItem{
			Target:     host,
			Kind:       "ip",
			Class:      feedClassAssetInventory,
			Source:     "neighborhood-expansion",
			Provenance: "masscan+nmap",
		})
		if err != nil {
			continue
		}
		if ok {
			total++
		}
	}

	// Clear processed expand queue keys and record subnet scan times.
	for _, batch := range batches {
		_ = s.m.pg.SetSchedState(batch.key, "[]")
	}
	for subnet := range subnetSeeds {
		_ = s.m.pg.SetSchedState("kev:subnet:"+hashFeedTarget(subnet), now.Format(time.RFC3339))
	}

	return total, nil
}

type rdapNeighborhoodResponse struct {
	Name string `json:"name"`
}

type neighborhoodHost struct {
	ip   string
	port int
}

type neighborhoodNmapResult struct {
	ip      string
	port    int
	service string
	banner  string
}

func scanNeighborhoodHosts(ctx context.Context, hosts []neighborhoodHost, parallel int, scan func(context.Context, neighborhoodHost) ([]byte, error)) []neighborhoodNmapResult {
	if len(hosts) == 0 {
		return nil
	}
	if parallel <= 0 {
		parallel = 5
	}
	if parallel > len(hosts) {
		parallel = len(hosts)
	}
	jobs := make(chan neighborhoodHost)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []neighborhoodNmapResult
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				output, err := scan(ctx, h)
				if err != nil {
					continue
				}
				for _, line := range strings.Split(string(output), "\n") {
					if !strings.Contains(line, "open") || !strings.Contains(line, "/tcp") {
						continue
					}
					fields := strings.Fields(line)
					if len(fields) < 3 {
						continue
					}
					banner := ""
					if len(fields) >= 4 {
						banner = strings.Join(fields[3:], " ")
					}
					mu.Lock()
					results = append(results, neighborhoodNmapResult{ip: h.ip, port: h.port, service: fields[2], banner: banner})
					mu.Unlock()
				}
			}
		}()
	}
send:
	for _, h := range hosts {
		select {
		case jobs <- h:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

func denseNeighborhoodOrg(hosts map[string]struct{}) (string, int, bool) {
	counts := make(map[string]int)
	for key := range hosts {
		org := strings.SplitN(key, "|", 2)[0]
		if org != "" {
			counts[org]++
		}
	}
	var selected string
	max := 0
	for org, count := range counts {
		if count > max {
			selected, max = org, count
		}
	}
	return selected, max, max > 5
}

func lookupNeighborhoodOrg(ctx context.Context, ip string) (string, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", fmt.Errorf("invalid IP address")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.arin.net/registry/ip/"+parsed.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("rdap status %d", resp.StatusCode)
	}
	var body rdapNeighborhoodResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	return strings.TrimSpace(body.Name), nil
}

func runMasscanSubnet(ctx context.Context, path, subnet string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, "-p1-65535", "--rate=1000", subnet)
	return cmd.Output()
}

func parseMasscanHosts(output []byte) []neighborhoodHost {
	var out []neighborhoodHost
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.Contains(line, "Discovered open port") {
			continue
		}
		portParts := strings.Split(fields[3], "/")
		if len(portParts) != 2 {
			continue
		}
		port, err := strconv.Atoi(portParts[0])
		if err != nil || net.ParseIP(fields[5]) == nil {
			continue
		}
		out = append(out, neighborhoodHost{ip: fields[5], port: port})
	}
	return out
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

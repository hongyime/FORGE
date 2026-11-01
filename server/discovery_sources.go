package server

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

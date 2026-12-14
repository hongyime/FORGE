package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"forge/server/feedsources"
)

// epssScoresStateKey holds the full EPSS score map (CVE -> score) as one
// JSON blob. The whole file is ~426k rows; storing one event row per score
// (tx + outbox each) would crawl and bloat autopilot_events, and event
// ingest silently drops everything when no task is active. One blob
// upsert per pass instead; the prioritiser merges it over KEV events.
const epssScoresStateKey = "epss:scores:v1"

// ingestFeedsource fetches one external corpus and stores every record as the
// threat_intel feed class. Nothing here can enqueue a live target; a failed
// source records a dropped-source event instead of retrying forever.
func (s *Server) ingestFeedsource(ctx context.Context, taskID int64, source, url string, client *feedsources.Client) (int, error) {
	if client == nil {
		client = feedsources.NewClient()
	}
	if source == "epss" {
		return s.ingestEPSSScores(ctx, taskID, url, client)
	}
	var records []feedsources.Record
	sink := func(rec feedsources.Record) error {
		records = append(records, rec)
		return nil
	}
	var fetched int
	var err error
	switch source {
	case "nvd":
		fetched, err = client.FetchNVD(ctx, url, sink)
	case "kev":
		fetched, err = client.FetchKEV(ctx, url, sink)
	case "epss":
		fetched, err = client.FetchEPSS(ctx, url, sink)
	case "exploitdb":
		fetched, err = client.FetchExploitDB(ctx, url, sink)
	case "rapid7":
		fetched, err = client.FetchRapid7(ctx, url, sink)
	case "github_advisory":
		fetched, err = client.FetchGitHubAdvisory(ctx, url, sink)
	default:
		err = fmt.Errorf("feedsource: unknown source %q", source)
	}
	if err != nil {
		s.recordFeedsourceFailure(taskID, source, err)
		return fetched, err
	}
	s.ingestThreatIntelRecords(taskID, source, records)
	return fetched, nil
}

// ingestEPSSScores fetches the whole EPSS file (unlimited) and stores every
// positive score in one scheduler_state blob, plus one summary event.
func (s *Server) ingestEPSSScores(ctx context.Context, taskID int64, url string, client *feedsources.Client) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, fmt.Errorf("feedsource: epss persistence unavailable")
	}
	client.MaxRecords = 0 // whole file, not the first 5000 rows
	scores := make(map[string]float64)
	fetched, err := client.FetchEPSS(ctx, url, func(rec feedsources.Record) error {
		if rec.EPSS > 0 {
			scores[rec.CVE] = rec.EPSS
		}
		return nil
	})
	if err != nil {
		s.recordFeedsourceFailure(taskID, "epss", err)
		return fetched, err
	}
	raw, err := json.Marshal(scores)
	if err != nil {
		return fetched, fmt.Errorf("feedsource: epss encode: %w", err)
	}
	if err := s.m.pg.SetSchedState(epssScoresStateKey, string(raw)); err != nil {
		return fetched, fmt.Errorf("feedsource: epss store: %w", err)
	}
	s.recordFeedClassEvent(taskID, "epss", feedClassEvent{
		Kind: "feed_source", Class: feedClassThreatIntel, Source: "epss",
		Provenance: "vendor_fetch", Status: "stored",
		Reason:       fmt.Sprintf("epss_scores_stored:%d", len(scores)),
		Extra:        map[string]string{"scores": strconv.Itoa(len(scores))},
	})
	return fetched, nil
}

// ingestThreatIntelRecords persists records as threat_intel class with their
// enrichment metadata. The CVE id is hashed into target_hash before storage.
func (s *Server) ingestThreatIntelRecords(taskID int64, source string, records []feedsources.Record) {
	for _, rec := range records {
		meta := map[string]string{
			"cve":    rec.CVE,
			"source": rec.Source,
		}
		if rec.Severity != "" {
			meta["severity"] = rec.Severity
		}
		if rec.Published != "" {
			meta["published"] = rec.Published
		} else if !rec.PublishedAt.IsZero() {
			meta["published"] = rec.PublishedAt.Format("2006-01-02")
		}
		if rec.DueDate != "" {
			meta["due_date"] = rec.DueDate
		}
		if rec.KEV {
			meta["kev"] = "true"
		}
		if rec.EPSS > 0 {
			meta["epss"] = fmt.Sprintf("%.4f", rec.EPSS)
		}
		if rec.ExternalID != "" {
			meta["external_id"] = rec.ExternalID
		}
		if rec.Title != "" {
			meta["title"] = rec.Title
		}
		targetID := rec.CVE
		if targetID == "" {
			targetID = rec.ExternalID
		}
		if targetID == "" {
			targetID = rec.Title
		}
		if targetID == "" {
			targetID = source
		}
		s.recordFeedClassEvent(taskID, targetID, feedClassEvent{
			Kind: "threat_intel", Class: feedClassThreatIntel, Source: source,
			Provenance: "vendor_record", Status: "stored", Reason: "threat_intel_record",
			Extra: meta,
		})
	}
}

func (s *Server) recordFeedsourceFailure(taskID int64, source string, err error) {
	reason := "source_failed"
	if err != nil {
		reason = "source_failed: " + err.Error()
	}
	s.recordFeedClassEvent(taskID, source, feedClassEvent{
		Kind: "feed_source", Class: feedClassThreatIntel, Source: source,
		Provenance: "vendor_fetch", Status: "dropped", Reason: reason,
	})
}

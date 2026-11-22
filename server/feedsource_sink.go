package server

import (
	"context"
	"fmt"

	"forge/server/feedsources"
)

// ingestFeedsource fetches one external corpus and stores every record as the
// threat_intel feed class. Nothing here can enqueue a live target; a failed
// source records a dropped-source event instead of retrying forever.
func (s *Server) ingestFeedsource(ctx context.Context, taskID int64, source, url string, client *feedsources.Client) (int, error) {
	if client == nil {
		client = feedsources.NewClient()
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

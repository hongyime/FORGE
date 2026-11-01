package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

// feedClass is the provenance class of one feed target. Only asset_inventory
// items may become live targets; threat_intel is stored for context and
// observation must be promoted through an explicit asset link first.
type feedClass string

const (
	feedClassAssetInventory feedClass = "asset_inventory"
	feedClassThreatIntel    feedClass = "threat_intel"
	feedClassObservation    feedClass = "observation"
)

// feedClassEvent is the persisted provenance record. Only the hashed target is
// written; the raw target never reaches details_json or a log line.
type feedClassEvent struct {
	TargetHash string            `json:"target_hash"`
	Kind       string            `json:"kind,omitempty"`
	Class      feedClass         `json:"class"`
	Source     string            `json:"source,omitempty"`
	Provenance string            `json:"provenance,omitempty"`
	Status     string            `json:"status"`
	Reason     string            `json:"reason,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
}

func hashFeedTarget(target string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(target))))
	return hex.EncodeToString(sum[:])
}

// classifyFeedTarget applies the separation rule: threat-intel sources and
// advisory URLs never become targets; urlscan observations need a promotion
// check first; everything else is asset inventory.
func classifyFeedTarget(target, source string) (feedClass, bool, string) {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "nvd", "kev", "epss", "advisory", "threat_intel":
		return feedClassThreatIntel, false, "threat_intel_source"
	case "urlscan", "observation":
		return feedClassObservation, false, "observation_unlinked"
	}
	if isThreatIntelURL(target) {
		return feedClassThreatIntel, false, "threat_intel_url"
	}
	return feedClassAssetInventory, true, ""
}

// isThreatIntelURL reports whether a URL is an advisory/record page rather than
// a target endpoint. Detection is local; nothing is fetched.
func isThreatIntelURL(raw string) bool {
	if !strings.Contains(raw, "://") {
		return false
	}
	lower := strings.ToLower(raw)
	for _, token := range []string{
		"cve-", "/cve/", "cve_", "nvd.nist.gov", "cisa.gov", "epss",
		"/advisory", "advisory-", "security-advisory", "/article/", "/articles/",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// recordFeedClass persists one feed-class event. taskID <= 0 falls back to the
// active task; with no task at all the record is skipped (never guessed).
func (m *Manager) recordFeedClass(taskID int64, ev feedClassEvent) error {
	if m == nil || m.pg == nil {
		return nil
	}
	if taskID <= 0 {
		if task := m.ActiveTask(); task != nil {
			taskID, _ = strconv.ParseInt(task.ID, 10, 64)
		}
	}
	if taskID <= 0 {
		return nil
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return m.pg.AppendEventDetails(taskID, "feed_class", raw)
}

func (s *Server) recordFeedClassEvent(taskID int64, target string, ev feedClassEvent) {
	if s == nil || s.m == nil {
		return
	}
	ev.TargetHash = hashFeedTarget(target)
	_ = s.m.recordFeedClass(taskID, ev)
}

// enqueueFeedItem classifies and (only for inventory) enqueues one target.
func (s *Server) enqueueFeedItem(taskID int64, item feedItem) (bool, error) {
	item.Target = strings.TrimSpace(item.Target)
	if item.Target == "" {
		return false, nil
	}
	if item.Kind == "" {
		_, kind, err := normalizeIntakeTarget(item.Target)
		if err != nil {
			s.recordFeedClassEvent(taskID, item.Target, feedClassEvent{
				Class: feedClassObservation, Source: item.Source, Status: "dropped", Reason: "invalid_target",
			})
			return false, nil
		}
		item.Kind = kind
	}
	class, keep, reason := classifyFeedTarget(item.Target, item.Source)
	if item.Class != "" {
		class = item.Class
		if class == feedClassAssetInventory {
			// An explicit inventory class is a completed promotion check.
			keep, reason = true, ""
		}
	}
	if class == feedClassThreatIntel {
		keep, reason = false, "threat_intel"
	}
	if !keep {
		s.recordFeedClassEvent(taskID, item.Target, feedClassEvent{
			Kind: item.Kind, Class: class, Source: item.Source, Provenance: item.Provenance,
			Status: "dropped", Reason: reason,
		})
		return false, nil
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return false, nil
	}
	n, err := enqueueFeedTargets(targetFeedPath(), []string{item.Target}, item.Kind, feedMaxPerCycle(), s.m.pg.ClaimTargetLease)
	if err != nil {
		return false, err
	}
	status, reason := "enqueued", ""
	if n == 0 {
		status, reason = "dropped", "duplicate_or_leased"
	}
	s.recordFeedClassEvent(taskID, item.Target, feedClassEvent{
		Kind: item.Kind, Class: class, Source: item.Source, Provenance: item.Provenance,
		Status: status, Reason: reason,
	})
	return n > 0, nil
}

// enqueueUrlscanObservation promotes a urlscan-derived host only when it is
// linked to an existing root_domain asset; otherwise it stays an observation.
func (s *Server) enqueueUrlscanObservation(taskID int64, raw string) (bool, error) {
	host, kind, err := normalizeIntakeTarget(raw)
	if err != nil {
		s.recordFeedClassEvent(taskID, raw, feedClassEvent{
			Class: feedClassObservation, Source: "urlscan", Status: "dropped", Reason: "invalid_target",
		})
		return false, nil
	}
	if !s.feedAssetLinked(host) {
		s.recordFeedClassEvent(taskID, host, feedClassEvent{
			Kind: kind, Class: feedClassObservation, Source: "urlscan",
			Provenance: "observation", Status: "dropped", Reason: "no_asset_link",
		})
		return false, nil
	}
	return s.enqueueFeedItem(taskID, feedItem{
		Target: host, Kind: "subdomain", Class: feedClassAssetInventory,
		Source: "urlscan", Provenance: "observation->asset_inventory",
	})
}

// feedAssetLinked reports whether host equals a known root_domain or is one of
// its subdomains.
func (s *Server) feedAssetLinked(host string) bool {
	if s == nil || s.m == nil || s.m.Assets() == nil || strings.TrimSpace(host) == "" {
		return false
	}
	roots, err := s.m.Assets().QueryByType("root_domain", 5000, 0)
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, asset := range roots {
		if asset == nil || strings.TrimSpace(asset.Domain) == "" {
			continue
		}
		root := strings.ToLower(asset.Domain)
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

// feedItem is one classified target on its way to the feed.
type feedItem struct {
	Target     string
	Kind       string
	Class      feedClass
	Source     string
	Provenance string
}

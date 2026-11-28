package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter is the contract for the notification_channels.filter JSONB column: per-channel
// delivery filter conditions. All fields are optional; absent means "no filter" -- which is
// also the correct fallback for malformed config, see ParseFilter.
type Filter struct {
	// MinSeverity is the minimum severity threshold (low/medium/high/critical); empty = no threshold.
	MinSeverity string `json:"min_severity"`
	// TaskIDs / AssetIDs: empty slice means no restriction; non-empty requires the event to
	// intersect the list.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// VulnClassInclude: empty means accept all; non-empty requires vulnclass to match at least one keyword.
	// VulnClassExclude: matching any keyword excludes the event (exclusion takes priority over inclusion).
	// Matching is case-insensitive substring -- safer than regex: a misconfigured regex silently
	// disables a channel; a misconfigured keyword just filters less precisely.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange controls whether this channel receives finding status-change events (only
	// meaningful in realtime mode).
	OnStatusChange bool `json:"on_status_change"`
	// OnOperationalAlerts independently enables system-degradation alerts.
	OnOperationalAlerts bool `json:"on_operational_alerts"`
}

// ParseFilter parses a channel filter config.
//
// Never returns an error. This is intentional: a malformed filter degrades to a zero-value
// Filter (= no filter = all events match), because for a vulnerability notification system
// over-notifying is far better than silently missing a critical. Letting parse failure mean
// "no pushes" gives users a channel that looks configured but delivers nothing -- the worst
// possible failure mode.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		return f
	}
	// On parse failure f stays at its zero value, i.e. no filter.
	_ = json.Unmarshal(raw, &f)
	return f
}

// ValidMinSeverity reports whether s is a valid severity threshold (empty string means no threshold).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate checks the constrained-value fields of a filter config, called when saving a
// channel.
//
// Why enforce at write time: Match treats an unknown threshold as `rank >= 0`, which is always
// true -- so a typo in min_severity ("hgih") silently disables the filter, sending all findings
// to the channel. This is consistent with the "over-notify rather than miss" philosophy
// (nothing is lost), but the user thinks they have severity filtering enabled while their
// entire finding stream floods the group. Silent degradation at the entry point should be
// caught here.
//
// Validate is only used on the write path. The read path still uses ParseFilter's lenient
// semantics so that pre-existing bad values in the database don't make a channel unreadable.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("invalid minimum severity: %q. Choose low / medium / high / critical, or leave it empty for no limit", f.MinSeverity)
	}
	return nil
}

// Match reports whether an event should be delivered to a channel with this filter.
//
// Never returns an error -- same rationale as ParseFilter: any internal exception is treated
// as "matches". Evaluation order: event kind -> severity threshold -> task/asset scope ->
// vuln class keywords.
func Match(f Filter, s Snapshot) bool {
	if s.Kind == EventOperationalAlert {
		return f.OnOperationalAlerts
	}
	// Status-change events are only delivered to channels that explicitly opt in. Default off,
	// because most users expect "notification" to mean "new vulnerability found", not a running
	// log of every status transition.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// Exclusion takes priority: any matching exclude keyword disqualifies the event, even if
	// it also matches the include list.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

func intersectsInt(a, b []int64) bool {
	// Linear scan is fine; both sides are "a few dozen user-selected IDs"; building a map
	// costs more than it saves.
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

// containsAnyFold 报告 s 是否包含 keywords 中任一关键词(大小写不敏感).
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

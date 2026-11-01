package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

const (
	discoveryMetricsAction = "discovery_metrics"
	discoveryMetricsDays   = 7
	discoveryKeyPrefixLen  = 16
)

// discoveryMetricKey is the short sha256 prefix used for metric keys. The raw
// target never appears in details_json.
func discoveryMetricKey(target string) string {
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:])[:discoveryKeyPrefixLen]
}

// recordDiscoveryMetric writes one per-candidate metric row for a source.
func (m *Manager) recordDiscoveryMetric(taskID int64, source, target, status string) error {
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
	details, err := json.Marshal(map[string]any{
		"day":        time.Now().UTC().Format("2006-01-02"),
		"source":     source,
		"target_key": discoveryMetricKey(target),
		"status":     status,
	})
	if err != nil {
		return err
	}
	return m.pg.AppendEventDetails(taskID, discoveryMetricsAction, details)
}

// recordDiscoveryCounters writes one daily per-source counter row
// (candidates/dropped/promoted).
func (m *Manager) recordDiscoveryCounters(taskID int64, source string, candidates, dropped, promoted int) error {
	if m == nil || m.pg == nil || taskID <= 0 {
		return nil
	}
	details, err := json.Marshal(map[string]any{
		"day":        time.Now().UTC().Format("2006-01-02"),
		"source":     source,
		"key_hash":   discoveryMetricKey(source),
		"candidates": candidates,
		"dropped":    dropped,
		"promoted":   promoted,
	})
	if err != nil {
		return err
	}
	return m.pg.AppendEventDetails(taskID, discoveryMetricsAction, details)
}

// DiscoveryMetrics is the feed-to-engagement conversion over the window.
type DiscoveryMetrics struct {
	WindowDays int     `json:"window_days"`
	Candidates int     `json:"candidates"`
	Engaged    int     `json:"engaged"`
	Conversion float64 `json:"conversion"`
}

// discoveryMetricsForKind computes the conversion metric from the existing
// target_leases and tasks tables. An empty kind spans every lease.
func (m *Manager) discoveryMetricsForKind(kind string, days int) (DiscoveryMetrics, error) {
	if days <= 0 {
		days = discoveryMetricsDays
	}
	metrics := DiscoveryMetrics{WindowDays: days}
	if m == nil || m.pg == nil {
		return metrics, nil
	}
	since := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	where := ""
	args := []any{since}
	if kind != "" {
		where = " AND kind=$2"
		args = append(args, kind)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM target_leases WHERE created_at >= $1`+where, args...).Scan(&metrics.Candidates); err != nil {
		return metrics, fmt.Errorf("discovery metrics candidates: %w", err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM target_leases l
JOIN tasks t ON l.task_id = t.id
WHERE l.updated_at >= $1 AND t.deleted_at IS NULL`+where, args...).Scan(&metrics.Engaged); err != nil {
		return metrics, fmt.Errorf("discovery metrics engaged: %w", err)
	}
	if metrics.Candidates > 0 {
		metrics.Conversion = float64(metrics.Engaged) / float64(metrics.Candidates)
	}
	return metrics, nil
}

func (m *Manager) discoveryConversionMetrics(days int) (DiscoveryMetrics, error) {
	return m.discoveryMetricsForKind("", days)
}

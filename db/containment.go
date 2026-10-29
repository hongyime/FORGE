package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ContainmentDecision is the result of checking an origin_target against the
// task's target list.
type ContainmentDecision struct {
	Allowed bool
	Reason  string
}

// targetKeys canonicalises one target identifier into compare keys: the value
// itself plus its hostname when it is a URL or host:port.
func targetKeys(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	seen := map[string]struct{}{}
	add := func(s string) {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	add(raw)
	if u, err := url.Parse(raw); err == nil {
		add(u.Hostname())
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		add(host)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}

// TargetContained reports whether originTarget belongs to targets. Comparison is
// case-insensitive and also matches a URL's hostname, so a credential fact
// recorded from https://app.example.com/login is contained by app.example.com.
func TargetContained(originTarget string, targets []string) bool {
	origin := targetKeys(originTarget)
	if len(origin) == 0 {
		return false
	}
	allowed := map[string]struct{}{}
	for _, t := range targets {
		for _, k := range targetKeys(t) {
			allowed[k] = struct{}{}
		}
	}
	for _, k := range origin {
		if _, ok := allowed[k]; ok {
			return true
		}
	}
	return false
}

// EvaluateContainment wraps TargetContained with an operator-readable reason.
func EvaluateContainment(originTarget string, targets []string) ContainmentDecision {
	if TargetContained(originTarget, targets) {
		return ContainmentDecision{Allowed: true}
	}
	return ContainmentDecision{
		Allowed: false,
		Reason:  fmt.Sprintf("origin_target %q is not on this task's target list", originTarget),
	}
}

// TargetContained checks a fact's origin_target against the assets currently on
// the task's target list (assets.task_ids). Assets discovered by FORGE are
// appended to task_ids automatically, so an auto-added target is allowed.
func (s *AssetStore) TargetContained(taskID int64, originTarget string) (bool, error) {
	targets, err := s.TaskTargets(taskID)
	if err != nil {
		return false, err
	}
	return TargetContained(originTarget, targets), nil
}

// TaskTargets returns the identifiers of every asset attached to a task.
func (s *AssetStore) TaskTargets(taskID int64) ([]string, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''), COALESCE(url,''), COALESCE(app_name,'')
FROM assets WHERE $1 = ANY(task_ids)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var domain, rootDomain, ip, rawURL, appName string
		if err := rows.Scan(&domain, &rootDomain, &ip, &rawURL, &appName); err != nil {
			return nil, err
		}
		for _, v := range []string{domain, rootDomain, ip, rawURL, appName} {
			if strings.TrimSpace(v) != "" {
				out = append(out, v)
			}
		}
	}
	return out, rows.Err()
}

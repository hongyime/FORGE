package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"forge/db"
)

type EndpointPromotionOptions struct {
	Limit        int    `json:"limit"`
	PriorityOnly bool   `json:"priority_only"`
	Pattern      string `json:"pattern,omitempty"`
}

type EndpointPromotionResult struct {
	OK        bool     `json:"ok"`
	Promoted  int      `json:"promoted"`
	Endpoints []string `json:"endpoints"`
	Error     string   `json:"error,omitempty"`
}

type endpointCandidate struct {
	id     int64
	raw    string
	target string
}

// canonicalEndpointURL keeps endpoint asset URLs comparable before host-level
// task admission.
func canonicalEndpointURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("invalid endpoint URL")
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("invalid endpoint URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	if u.Path == "/" && u.RawQuery == "" {
		u.Path = ""
	}
	return u.String(), nil
}

func staticEndpointReason(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid_url"
	}
	if isStaticAssetPath(u.Path) {
		return "static_asset"
	}
	return ""
}

func endpointGoalKeys(goal string) []string {
	if canonical, err := canonicalEndpointURL(goal); err == nil {
		keys := []string{"url:" + canonical}
		if target, err := endpointIntakeTarget(canonical); err == nil {
			keys = append(keys, "target:"+target)
		}
		return keys
	}
	if target, _, err := normalizeIntakeTarget(goal); err == nil {
		return []string{"target:" + target}
	}
	return nil
}

// endpointIntakeTarget intentionally collapses path and query variants to one
// host-level recon task. The asset itself retains the full URL for evidence.
func endpointIntakeTarget(canonical string) (string, error) {
	u, err := url.Parse(canonical)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid endpoint URL")
	}
	target, _, err := normalizeIntakeTarget(u.Hostname())
	return target, err
}

func (s *Server) endpointTaskGoals(ctx context.Context) (map[string]bool, error) {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT goal FROM tasks WHERE deleted_at IS NULL AND status NOT IN ('done','failed','timeout')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	goals := map[string]bool{}
	for rows.Next() {
		var goal string
		if err := rows.Scan(&goal); err != nil {
			return nil, err
		}
		for _, key := range endpointGoalKeys(goal) {
			goals[key] = true
		}
	}
	return goals, rows.Err()
}

func (s *Server) markEndpointAssets(ctx context.Context, ids []int64, status, reason string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.m.pg.ExecContext(ctx, `UPDATE assets SET extra=COALESCE(extra, '{}'::jsonb) || jsonb_build_object(
	  'endpoint_promotion_status', $2::text, 'endpoint_promotion_reason', $3::text,
  'endpoint_promotion_at', now()::text)
WHERE id=ANY($1)`, ids, status, reason)
	return err
}

// PromoteDiscoveredEndpoints selects endpoint assets, canonicalizes and compares
// targets in Go, and records terminal promotion outcomes on the source assets.
func (s *Server) PromoteDiscoveredEndpoints(ctx context.Context, opts EndpointPromotionOptions) (int, []string, error) {
	if s.m == nil || s.m.pg == nil {
		return 0, nil, fmt.Errorf("database unavailable")
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT id, url FROM assets WHERE type='endpoint' AND url IS NOT NULL AND url != ''
 AND (extra->>'endpoint_promotion_status') IS DISTINCT FROM 'promoted'
 AND (extra->>'endpoint_promotion_status') IS DISTINCT FROM 'existing'
 AND (extra->>'endpoint_promotion_status') IS DISTINCT FROM 'skipped'`
	args := []any{}
	if opts.PriorityOnly {
		query += ` AND (url ~* '\.(do|action|jsp|php|asp|aspx|json|xml)' OR url ~* '(admin|api|login|upload|download|auth|\?)')`
	}
	if pattern := strings.TrimSpace(opts.Pattern); pattern != "" {
		args = append(args, pattern)
		query += fmt.Sprintf(` AND url ~* $%d`, len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(` ORDER BY id LIMIT $%d`, len(args))
	rows, err := s.m.pg.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, nil, fmt.Errorf("query endpoint assets: %w", err)
	}
	defer rows.Close()
	var candidates []endpointCandidate
	var skipped []int64
	for rows.Next() {
		var c endpointCandidate
		if err := rows.Scan(&c.id, &c.raw); err != nil {
			return 0, nil, fmt.Errorf("scan endpoint assets: %w", err)
		}
		if staticEndpointReason(c.raw) != "" {
			skipped = append(skipped, c.id)
			continue
		}
		canonical, err := canonicalEndpointURL(c.raw)
		if err != nil {
			if err := s.markEndpointAssets(ctx, []int64{c.id}, "skipped", "invalid_url"); err != nil {
				return 0, nil, fmt.Errorf("mark invalid endpoint: %w", err)
			}
			continue
		}
		c.target, err = endpointIntakeTarget(canonical)
		if err != nil {
			if err := s.markEndpointAssets(ctx, []int64{c.id}, "skipped", "invalid_host"); err != nil {
				return 0, nil, fmt.Errorf("mark invalid endpoint host: %w", err)
			}
			continue
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("scan endpoint assets: %w", err)
	}
	if err := s.markEndpointAssets(ctx, skipped, "skipped", "static_asset"); err != nil {
		return 0, nil, fmt.Errorf("mark static endpoints: %w", err)
	}
	goals, err := s.endpointTaskGoals(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("list endpoint task goals: %w", err)
	}
	byTarget := map[string][]int64{}
	for _, c := range candidates {
		byTarget[c.target] = append(byTarget[c.target], c.id)
	}
	var targets []string
	for target, ids := range byTarget {
		if goals["target:"+target] {
			if err := s.markEndpointAssets(ctx, ids, "existing", "live_task"); err != nil {
				return 0, nil, fmt.Errorf("mark existing endpoints: %w", err)
			}
			continue
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return 0, nil, nil
	}
	start := true
	body, err := json.Marshal(intakeRequest{Targets: targets, Start: &start})
	if err != nil {
		return 0, nil, fmt.Errorf("marshal intake request: %w", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/intake", bytes.NewReader(body))
	s.intake(rec, req.WithContext(context.WithValue(ctx, admissionSourceKey{}, db.TaskAdmissionEndpoint)))
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		return 0, nil, fmt.Errorf("intake returned status %d: %s", rec.Code, rec.Body.String())
	}
	var intakeResult struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &intakeResult); err != nil {
		return 0, nil, fmt.Errorf("decode intake response: %w", err)
	}
	accepted := make(map[string]bool, len(intakeResult.Targets))
	for _, result := range intakeResult.Targets {
		if result.TaskID != "" && (result.Status == "created" || result.Status == "existing") {
			accepted[result.Target] = true
		}
	}
	var promoted []string
	for target, ids := range byTarget {
		if !accepted[target] {
			continue
		}
		if err := s.markEndpointAssets(ctx, ids, "promoted", "task_created_or_confirmed"); err != nil {
			return 0, nil, fmt.Errorf("mark promoted endpoints: %w", err)
		}
		if containsString(targets, target) {
			promoted = append(promoted, target)
		}
	}
	return len(promoted), promoted, nil
}

func (s *Server) promoteEndpointsHandler(w http.ResponseWriter, r *http.Request) {
	var opts EndpointPromotionOptions
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&opts)
	}
	if opts.Limit <= 0 {
		opts.Limit = 50
	}
	promoted, endpoints, err := s.PromoteDiscoveredEndpoints(r.Context(), opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, EndpointPromotionResult{OK: false, Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, EndpointPromotionResult{OK: true, Promoted: promoted, Endpoints: endpoints})
}

const (
	endpointReplenishIntervalDefaultMinutes = 10
	endpointReplenishBatchDefault           = 50
)

func (s *Server) endpointReplenishmentLoop(ctx context.Context) {
	interval := time.Duration(endpointReplenishIntervalDefaultMinutes) * time.Minute
	if envVal := os.Getenv("FORGE_ENDPOINT_REPLENISH_INTERVAL_MINUTES"); envVal != "" {
		if m, err := strconv.Atoi(envVal); err == nil && m > 0 {
			interval = time.Duration(m) * time.Minute
		}
	}
	batch := endpointReplenishBatchDefault
	if envVal := os.Getenv("FORGE_ENDPOINT_REPLENISH_BATCH"); envVal != "" {
		if b, err := strconv.Atoi(envVal); err == nil && b > 0 {
			batch = b
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	promote := func() {
		if !s.campaignEnabled() {
			return
		}
		promoted, _, err := s.PromoteDiscoveredEndpoints(ctx, EndpointPromotionOptions{Limit: batch, PriorityOnly: true})
		if err != nil {
			log.Printf("[promoter] replenishment error: %v", err)
		} else if promoted > 0 {
			log.Printf("[promoter] auto-replenished %d priority endpoints into active campaign", promoted)
		}
	}
	promote()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			promote()
		}
	}
}

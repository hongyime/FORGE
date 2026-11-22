package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"time"
)

// EndpointPromotionOptions controls how discovered endpoint assets are selected for promotion.
type EndpointPromotionOptions struct {
	Limit        int    `json:"limit"`
	PriorityOnly bool   `json:"priority_only"`
	Pattern      string `json:"pattern,omitempty"`
}

// EndpointPromotionResult reports the outcome of promoting endpoints into active tasks.
type EndpointPromotionResult struct {
	OK        bool     `json:"ok"`
	Promoted  int      `json:"promoted"`
	Endpoints []string `json:"endpoints"`
	Error     string   `json:"error,omitempty"`
}

// PromoteDiscoveredEndpoints selects discovered endpoint assets from the database
// that do not yet have active tasks, and promotes them through intake into active url tasks.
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

	query := `
		SELECT DISTINCT a.url
		FROM assets a
		LEFT JOIN tasks t ON t.goal = a.url AND t.deleted_at IS NULL
		WHERE a.type = 'endpoint'
		  AND a.url IS NOT NULL
		  AND a.url != ''
		  AND (a.extra->>'promoted_to_target') IS DISTINCT FROM 'true'
		  AND t.id IS NULL
	`
	args := []any{}
	argIdx := 1

	if opts.PriorityOnly {
		query += ` AND (a.url ~* '\.(pdf|do|action|jsp|php|asp|aspx|json|xml)' OR a.url ~* '(admin|api|login|upload|download|auth|\?)')`
	}
	if strings.TrimSpace(opts.Pattern) != "" {
		query += fmt.Sprintf(` AND a.url ~* $%d`, argIdx)
		args = append(args, strings.TrimSpace(opts.Pattern))
		argIdx++
	}

	query += fmt.Sprintf(` ORDER BY a.url LIMIT $%d`, argIdx)
	args = append(args, limit)

	rows, err := s.m.pg.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, nil, fmt.Errorf("query endpoint assets: %w", err)
	}
	defer rows.Close()

	var candidates []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil && strings.TrimSpace(u) != "" {
			candidates = append(candidates, strings.TrimSpace(u))
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("scan endpoint assets: %w", err)
	}
	if len(candidates) == 0 {
		return 0, nil, nil
	}

	start := true
	req := intakeRequest{
		Targets: candidates,
		Start:   &start,
	}
	body, err := json.Marshal(req)
	if err != nil {
		return 0, nil, fmt.Errorf("marshal intake request: %w", err)
	}

	rec := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/intake", bytes.NewReader(body))
	s.intake(rec, request.WithContext(context.WithValue(ctx, feedTargetsResolvedKey{}, true)))

	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		return 0, nil, fmt.Errorf("intake returned status %d: %s", rec.Code, rec.Body.String())
	}

	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return 0, nil, fmt.Errorf("parse intake response: %w", err)
	}

	var promoted []string
	for _, t := range out.Targets {
		if t.Status == "created" {
			promoted = append(promoted, t.Target)
		}
	}

	if len(promoted) > 0 {
		if _, err := s.m.pg.ExecContext(ctx, `
			UPDATE assets
			SET extra = jsonb_set(COALESCE(extra, '{}'::jsonb), '{promoted_to_target}', '"true"')
			WHERE type = 'endpoint' AND url = ANY($1)
		`, promoted); err != nil {
			return 0, nil, fmt.Errorf("mark promoted endpoints: %w", err)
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
		writeJSON(w, http.StatusInternalServerError, EndpointPromotionResult{
			OK:    false,
			Error: err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, EndpointPromotionResult{
		OK:        true,
		Promoted:  promoted,
		Endpoints: endpoints,
	})
}

const (
	endpointReplenishIntervalDefaultMinutes = 10
	endpointReplenishBatchDefault           = 50
)

// endpointReplenishmentLoop periodically promotes un-attacked high-value endpoints
// from the assets table into active URL campaign tasks.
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

	// Run one promotion immediately on startup, then wait for the ticker.
	if s.campaignEnabled() {
		if promoted, _, err := s.PromoteDiscoveredEndpoints(ctx, EndpointPromotionOptions{
			Limit:        batch,
			PriorityOnly: true,
		}); err != nil {
			log.Printf("[promoter] initial replenishment error: %v", err)
		} else if promoted > 0 {
			log.Printf("[promoter] auto-replenished %d priority endpoints into active campaign", promoted)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.campaignEnabled() {
				continue
			}
			promoted, _, err := s.PromoteDiscoveredEndpoints(ctx, EndpointPromotionOptions{
				Limit:        batch,
				PriorityOnly: true,
			})
			if err != nil {
				log.Printf("[promoter] background replenishment error: %v", err)
			} else if promoted > 0 {
				log.Printf("[promoter] auto-replenished %d priority endpoints into active campaign", promoted)
			}
		}
	}
}

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

const (
	// codeLeakBodyMax caps one search response body.
	codeLeakBodyMax int64 = 512 << 10
	// codeLeakTimeout bounds one search request.
	codeLeakTimeout = 15 * time.Second
	// codeLeakHitsPerQuery keeps the report small and readable.
	codeLeakHitsPerQuery = 5
)

// codeLeakAPIBase is the GitHub REST root. Tests point it at httptest.
var codeLeakAPIBase = "https://api.github.com"

// codeLeakQuery is one deterministic search probe for a leaked artefact.
type codeLeakQuery struct {
	Label string
	Query string
}

// codeLeakQueries returns the probes for a target: state files, env files, and
// hard-coded AWS access keys are the highest-value passive leaks.
func codeLeakQueries(target string) []codeLeakQuery {
	return []codeLeakQuery{
		{"tfstate", target + " extension:tfstate"},
		{"env-file", target + " filename:.env"},
		{"aws-key", target + " aws_access_key_id"},
	}
}

// codeLeakHit is one repository file the search surfaced.
type codeLeakHit struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
}

// codeLeakQueryResult is the outcome of one probe.
type codeLeakQueryResult struct {
	Label string        `json:"label"`
	Query string        `json:"query"`
	Total int           `json:"total"`
	Hits  []codeLeakHit `json:"hits"`
	Error string        `json:"error,omitempty"`
}

// codeLeakReport is the whole tool payload. Skipped is the accepted no-token
// outcome: a missing operator token is not a failure.
type codeLeakReport struct {
	Target  string                `json:"target"`
	Skipped bool                  `json:"skipped"`
	Reason  string                `json:"reason,omitempty"`
	Queries []codeLeakQueryResult `json:"queries"`
}

// runCodeLeakSearch performs the probes. It never returns an error for a missing
// token or a single failed query: both are recorded on the report so the caller
// can hand off with the evidence it does have.
func runCodeLeakSearch(ctx context.Context, client *http.Client, apiBase, token, target string) (codeLeakReport, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return codeLeakReport{}, fmt.Errorf("target is required")
	}
	report := codeLeakReport{Target: target, Queries: []codeLeakQueryResult{}}
	token = strings.TrimSpace(token)
	if token == "" {
		report.Skipped = true
		report.Reason = githubTokenEnv + " is not set; code-leak search skipped"
		return report, nil
	}
	if client == nil {
		client = cloudReconHTTPClient
	}
	for _, q := range codeLeakQueries(target) {
		report.Queries = append(report.Queries, searchCode(ctx, client, apiBase, token, q))
	}
	return report, nil
}

// searchCode runs one GitHub code-search request.
func searchCode(ctx context.Context, client *http.Client, apiBase, token string, q codeLeakQuery) codeLeakQueryResult {
	res := codeLeakQueryResult{Label: q.Label, Query: q.Query, Hits: []codeLeakHit{}}
	ctx, cancel := context.WithTimeout(ctx, codeLeakTimeout)
	defer cancel()
	u := strings.TrimSuffix(apiBase, "/") + "/search/code?q=" + url.QueryEscape(q.Query) + "&per_page=" + fmt.Sprint(codeLeakHitsPerQuery)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		res.Error = "build request: " + err.Error()
		return res
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", cloudReconUserAgent)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		res.Error = fmt.Sprintf("unexpected status %d", resp.StatusCode)
		return res
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, codeLeakBodyMax))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	var payload struct {
		TotalCount int `json:"total_count"`
		Items      []struct {
			Path       string `json:"path"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Error = "parse response: " + err.Error()
		return res
	}
	res.Total = payload.TotalCount
	for _, item := range payload.Items {
		if len(res.Hits) == codeLeakHitsPerQuery {
			break
		}
		res.Hits = append(res.Hits, codeLeakHit{Repo: item.Repository.FullName, Path: item.Path})
	}
	return res
}

// codeLeakToken returns the operator-supplied GitHub token, if any.
func codeLeakToken() string { return strings.TrimSpace(os.Getenv(githubTokenEnv)) }

// codeLeakSearchTool searches GitHub for leaked state/env/key files.
func codeLeakSearchTool() actool.CoreTool {
	return roTool("code_leak_search",
		"Passive GitHub code search for leaked artefacts tied to a target: Terraform state (.tfstate), .env files, and hard-coded AWS access keys. Uses the operator's FORGE_GITHUB_TOKEN and skips cleanly (skipped=true) when it is not set. Read-only: three bounded search requests, first five repository paths per query, no cloning or file download.",
		objSchema(map[string]any{
			"target": strParam("Organization or domain to search for (e.g. acme.com)"),
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			report, err := runCodeLeakSearch(ctx, cloudReconHTTPClient, codeLeakAPIBase, codeLeakToken(), args.Target)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(report)
		})
}

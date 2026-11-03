package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"forge/config"
)

// urlScan searches historical URLScan results. The search API works without a
// key at a minor quota, but FORGE treats it as keyed so an unconfigured runtime
// never spends the shared unauthenticated quota or leaks target names.
type urlScan struct {
	*httpClient
	env  config.Env
	base string
}

func newURLScan(env config.Env, hc *httpClient) *urlScan {
	return &urlScan{httpClient: hc, env: env, base: "https://urlscan.io"}
}

func (c *urlScan) Name() string      { return "urlscan" }
func (c *urlScan) RequiresKey() bool { return true }

func (c *urlScan) Configured() bool {
	return strings.TrimSpace(c.env.URLScanAPIKey) != ""
}

func (c *urlScan) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *urlScan) Lookup(ctx context.Context, target string) (Result, error) {
	if c.env.OfflineStrict {
		return Result{}, ErrOfflineStrict
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	domain := normalizeHost(target)
	if domain == "" {
		return Result{}, ErrEmptyTarget
	}
	q := url.Values{"q": {"domain:" + domain}}
	header := http.Header{"API-Key": {strings.TrimSpace(c.env.URLScanAPIKey)}}
	body, err := c.get(ctx, "urlscan", c.base+"/api/v1/search/?"+q.Encode(), header)
	if err != nil {
		return Result{}, err
	}
	var out struct {
		Results []struct {
			Page struct {
				URL string `json:"url"`
			} `json:"page"`
			Task struct {
				URL string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Result{}, fmt.Errorf("urlscan: malformed response: %w", err)
	}
	var values []string
	for _, r := range out.Results {
		if u := strings.TrimSpace(r.Page.URL); u != "" {
			values = append(values, u)
			continue
		}
		if u := strings.TrimSpace(r.Task.URL); u != "" {
			values = append(values, u)
		}
	}
	return Result{
		Source:    "urlscan",
		Target:    domain,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}

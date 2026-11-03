package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"forge/config"
)

// crtSh collects Certificate Transparency names. crt.sh documents a limit of
// about 5 requests/min per IP (Sectigo maintainer, 2023) and terminates
// long-running queries; the shared client enforces 12s between calls.
type crtSh struct {
	*httpClient
	base string
}

func newCRTSh(env config.Env, hc *httpClient) *crtSh {
	base := strings.TrimRight(strings.TrimSpace(env.CRTShBaseURL), "/")
	if base == "" {
		base = "https://crt.sh"
	}
	return &crtSh{httpClient: hc, base: base}
}

func (c *crtSh) Name() string      { return "crtsh" }
func (c *crtSh) RequiresKey() bool { return false }
func (c *crtSh) Configured() bool  { return true }

func (c *crtSh) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *crtSh) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	domain := normalizeHost(target)
	if domain == "" {
		return Result{}, ErrEmptyTarget
	}
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	body, err := c.get(ctx, "crtsh", c.base+"/?"+q.Encode(), nil)
	if err != nil {
		return Result{}, err
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return Result{}, fmt.Errorf("crtsh: malformed response: %w", err)
	}
	var values []string
	for _, row := range rows {
		for _, name := range strings.Split(row.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "" {
				values = append(values, name)
			}
		}
	}
	return Result{
		Source:    "crtsh",
		Target:    domain,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}

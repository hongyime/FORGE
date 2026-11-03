package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"forge/config"
)

// wayback reads historical captured URLs from the Internet Archive CDX API.
// The maintainers recommend treating 24 req/min as the safe ceiling (2026);
// the shared client spaces calls and the result set is capped.
type wayback struct {
	*httpClient
	base string
}

func newWayback(env config.Env, hc *httpClient) *wayback {
	base := strings.TrimRight(strings.TrimSpace(env.WaybackBaseURL), "/")
	if base == "" {
		base = "http://web.archive.org"
	}
	return &wayback{httpClient: hc, base: base}
}

func (c *wayback) Name() string      { return "wayback" }
func (c *wayback) RequiresKey() bool { return false }
func (c *wayback) Configured() bool  { return true }

func (c *wayback) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *wayback) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	host := normalizeHost(target)
	if host == "" {
		return Result{}, ErrEmptyTarget
	}
	q := url.Values{
		"url":      {host + "/*"},
		"output":   {"json"},
		"fl":       {"original"},
		"collapse": {"urlkey"},
		"limit":    {strconv.Itoa(waybackLimit)},
	}
	body, err := c.get(ctx, "wayback", c.base+"/cdx/search/cdx?"+q.Encode(), nil)
	if err != nil {
		return Result{}, err
	}
	var values []string
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 {
		var rows [][]string
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return Result{}, fmt.Errorf("wayback: malformed response: %w", err)
		}
		for i, row := range rows {
			if i == 0 && len(row) == 1 && row[0] == "original" {
				continue
			}
			if len(row) > 0 {
				values = append(values, row[0])
			}
		}
	}
	return Result{
		Source:    "wayback",
		Target:    host,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}

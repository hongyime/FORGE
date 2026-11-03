package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"forge/config"
)

// commonCrawl reads the Common Crawl URL index. There is no stable "latest"
// alias: the collection id is discovered from collinfo.json (a keyless,
// documented endpoint) and cached. If discovery fails the connector says so
// instead of guessing a collection name. The index server publishes no numeric
// rate limit, only "do not overload"; calls are spaced like the other sources.
type commonCrawl struct {
	*httpClient
	base string

	mu         sync.Mutex
	collection string
}

func newCommonCrawl(env config.Env, hc *httpClient) *commonCrawl {
	base := strings.TrimRight(strings.TrimSpace(env.CommonCrawlBaseURL), "/")
	if base == "" {
		base = "https://index.commoncrawl.org"
	}
	return &commonCrawl{httpClient: hc, base: base}
}

func (c *commonCrawl) Name() string      { return "commoncrawl" }
func (c *commonCrawl) RequiresKey() bool { return false }
func (c *commonCrawl) Configured() bool  { return true }

func (c *commonCrawl) LookupQuery(ctx context.Context, query string) (Result, error) {
	return Result{}, ErrNotSupported
}

func (c *commonCrawl) Lookup(ctx context.Context, target string) (Result, error) {
	if err := c.preflight(target); err != nil {
		return Result{}, err
	}
	host := normalizeHost(target)
	if host == "" {
		return Result{}, ErrEmptyTarget
	}
	collection, err := c.collectionID(ctx)
	if err != nil {
		return Result{}, err
	}
	q := url.Values{
		"url":    {host + "/*"},
		"output": {"json"},
		"limit":  {strconv.Itoa(commonCrawlLimit)},
	}
	body, err := c.get(ctx, "commoncrawl", fmt.Sprintf("%s/%s-index?%s", c.base, collection, q.Encode()), nil)
	if err != nil {
		return Result{}, err
	}
	var values []string
	for _, line := range bytes.Split(body, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return Result{}, fmt.Errorf("commoncrawl: malformed response: %w", err)
		}
		values = append(values, rec.URL)
	}
	return Result{
		Source:    "commoncrawl",
		Target:    host,
		Values:    dedupe(values),
		FetchedAt: time.Now().UTC(),
	}, nil
}

func (c *commonCrawl) collectionID(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.collection != "" {
		return c.collection, nil
	}
	body, err := c.get(ctx, "commoncrawl", c.base+"/collinfo.json", nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrCollectionIDRequired, err)
	}
	var info []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("%w: %v", ErrCollectionIDRequired, err)
	}
	for _, it := range info {
		if id := strings.TrimSpace(it.ID); id != "" {
			c.collection = id
			return id, nil
		}
	}
	return "", ErrCollectionIDRequired
}

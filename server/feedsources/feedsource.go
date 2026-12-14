// Package feedsources fetches external threat-intel corpora (NVD, KEV, EPSS)
// with bounded pagination, rate limiting and context-aware retries. Records are
// context only; they are never turned into live targets by this package.
package feedsources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ClassThreatIntel is the feed class of every record this package emits.
const ClassThreatIntel = "threat_intel"

// ClassExploit marks records that reference exploit code or PoCs.
const ClassExploit = "exploit"

// Record is one threat-intel observation with its enrichment metadata.
type Record struct {
	CVE         string
	Severity    string
	Published   string
	DueDate     string
	EPSS        float64
	KEV         bool
	Source      string
	Class       string
	ExternalID  string    // ID in the source system (e.g., EDB-ID, GHSA-ID)
	Title       string    // Human-readable title
	PublishedAt time.Time // Parsed publication timestamp
}

// Sink receives each record. An error aborts the fetch.
type Sink func(Record) error

// Client bounds every external fetch. Zero values take the defaults in NewClient.
type Client struct {
	HTTP       *http.Client
	MaxPages   int
	PageSize   int
	MaxRecords int
	RateLimit  time.Duration
	MaxRetries int
	// Sleep is the rate-limit/backoff seam; nil uses a context-aware timer.
	Sleep func(context.Context, time.Duration) error
}

// NewClient returns the production defaults: 30s timeout, 5 pages, 200/page,
// 5000 EPSS records, NVD's 1 request/second, 3 retries.
func NewClient() *Client {
	return &Client{
		HTTP:       &http.Client{Timeout: 30 * time.Second},
		MaxPages:   5,
		PageSize:   200,
		MaxRecords: 5000,
		RateLimit:  time.Second,
		MaxRetries: 3,
	}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func backoffDelay(attempt int) time.Duration {
	d := 100 * time.Millisecond << attempt
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

// getJSON performs one GET with retries/backoff. Retries cover transient network
// errors, 429 and 5xx responses only; ctx cancellation stops immediately.
func (c *Client) getJSON(ctx context.Context, url string) ([]byte, error) {
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = NewClient().HTTP
	}
	retries := c.MaxRetries
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			_ = resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
			} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return body, nil
			} else if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
				lastErr = fmt.Errorf("feedsource: status %d", resp.StatusCode)
			} else {
				return nil, fmt.Errorf("feedsource: status %d", resp.StatusCode)
			}
		}
		if attempt < retries {
			if err := c.sleep(ctx, backoffDelay(attempt)); err != nil {
				return nil, err
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("feedsource: fetch failed")
	}
	return nil, lastErr
}

func decodeJSON(body []byte, out any) error {
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("feedsource: decode: %w", err)
	}
	return nil
}

// fetch performs one GET request and returns the response body for streaming.
// The caller must close the returned ReadCloser. Transient failures (network
// errors, 429, 5xx) retry with the same bounded backoff as getJSON: streaming
// callers (tarball/JSON catalogs) previously got a single attempt under a
// flat 30s client timeout, so one slow VPN download failed the whole sync.
// The flat timeout is dropped when the caller's ctx carries a deadline (the
// ctx bounds the download); without one, a bounded 2-minute client timeout
// applies instead of hanging forever.
func (c *Client) fetch(ctx context.Context, url string) (io.ReadCloser, error) {
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = NewClient().HTTP
	}
	hc := *httpClient
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		hc.Timeout = 0
	} else {
		hc.Timeout = 2 * time.Minute
	}
	retries := c.MaxRetries
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.Body, nil
		} else if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("feedsource: status %d", resp.StatusCode)
		} else {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("feedsource: status %d", resp.StatusCode)
		}
		if attempt < retries {
			if err := c.sleep(ctx, backoffDelay(attempt)); err != nil {
				return nil, err
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("feedsource: fetch failed")
	}
	return nil, lastErr
}

// Fetch performs one GET request and returns the response body for streaming.
// This is the public version of fetch for external callers.
// The caller must close the returned ReadCloser.
func (c *Client) Fetch(ctx context.Context, url string) (io.ReadCloser, error) {
	return c.fetch(ctx, url)
}

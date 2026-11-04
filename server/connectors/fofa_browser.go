package connectors

import (
	"context"
	"encoding/base64"
	"strings"

	"forge/config"
)

// fofaBrowser scrapes FOFA search results via a logged-in Chrome browser
// using Chrome DevTools Protocol. This bypasses API key requirements for
// small-scale queries (free tier = 1 page per query).
type fofaBrowser struct {
	*httpClient
	env       config.Env
	base      string
	profile   string
	cdpURL    string
}

func newFofaBrowser(env config.Env, hc *httpClient) *fofaBrowser {
	base := "https://fofa.info"
	if host := strings.TrimSpace(env.FOFAHostOverride); host != "" {
		base = "https://" + host
	}
	return &fofaBrowser{
		httpClient: hc,
		env:        env,
		base:       base,
		profile:    strings.TrimSpace(env.FOFABrowserProfile),
	}
}

func (c *fofaBrowser) Name() string      { return "fofa-browser" }
func (c *fofaBrowser) RequiresKey() bool { return false }

func (c *fofaBrowser) Configured() bool {
	return c.profile != "" || c.cdpURL != ""
}

// SetCDPURL configures the Chrome DevTools Protocol endpoint.
// Format: http://localhost:9222
func (c *fofaBrowser) SetCDPURL(u string) {
	c.cdpURL = strings.TrimSpace(u)
}

// Lookup is not implemented for browser-based FOFA (use LookupQuery).
func (c *fofaBrowser) Lookup(ctx context.Context, target string) (Result, error) {
	return Result{}, ErrNotSupported
}

// LookupQuery scrapes FOFA search results for an arbitrary query.
// It connects to a running Chrome instance via CDP, navigates to FOFA,
// and extracts results from the page. Requires the user to be logged in.
//
// shortcut: CDP implementation deferred — requires websocket + Chrome DevTools Protocol.
// Use fofa API connector for now. To implement: connect to CDP endpoint, navigate to
// FOFA search URL, wait for results, extract host/port from DOM. Requires:
// - github.com/chromedp/chromedp or similar CDP client
// - Logged-in Chrome profile (FORGE_FOFA_BROWSER_PROFILE)
// - Headless Chrome with remote debugging enabled (--remote-debugging-port=9222)
func (c *fofaBrowser) LookupQuery(ctx context.Context, query string) (Result, error) {
	if c.env.OfflineStrict {
		return Result{}, ErrOfflineStrict
	}
	if err := c.preflight(query); err != nil {
		return Result{}, err
	}
	if !c.Configured() {
		return Result{}, ErrNotConfigured
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return Result{}, ErrEmptyTarget
	}

	// Build FOFA search URL.
	qb64 := base64.StdEncoding.EncodeToString([]byte(query))
	_ = c.base + "/result?qbase64=" + qb64 // searchURL for future CDP use

	return Result{}, ErrNotSupported
}

// fofaBrowserResult represents a single FOFA search result row.
type fofaBrowserResult struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	Host string `json:"host"`
}

// parseFOFAPageResults extracts results from FOFA HTML page.
// This is a placeholder for future HTML parsing implementation.
func parseFOFAPageResults(html string) []fofaBrowserResult {
	// shortcut: HTML parsing not implemented — upgrade when CDP is wired.
	return nil
}

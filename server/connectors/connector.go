// Package connectors holds FORGE's free-only passive OSINT connectors. Every
// connector returns data from a provider that needs no paid subscription; the
// keyed providers stay inert (Configured false, ErrNotConfigured) until an
// operator supplies a credential. All requests are context-aware and bounded by
// the operator's web timeout, body cap and User-Agent.
package connectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"forge/config"
)

var (
	// ErrNotConfigured means the provider needs a credential that is not set.
	ErrNotConfigured = errors.New("connectors: provider is not configured")
	// ErrOfflineStrict means outbound network access is forbidden by policy.
	ErrOfflineStrict = errors.New("connectors: offline-strict forbids network access")
	// ErrEmptyTarget means the caller supplied no target to look up.
	ErrEmptyTarget = errors.New("connectors: empty target")
	// ErrNotSupported means the connector does not implement the requested operation.
	ErrNotSupported = errors.New("connectors: operation not supported")
	// ErrCollectionIDRequired means the Common Crawl collection id could not be
	// discovered (the collinfo.json call failed or returned nothing usable).
	ErrCollectionIDRequired = errors.New("connectors: Common Crawl collection id required")

	errResponseTooLarge = errors.New("connectors: response body exceeds size limit")
)

// statusError carries the HTTP status of a rejected response.
type statusError struct{ Code int }

func (e *statusError) Error() string { return fmt.Sprintf("connectors: http status %d", e.Code) }

// Result is one connector's answer for one target. Values are already
// normalized by the connector (deduped, lowercased where it applies).
type Result struct {
	Source    string
	Target    string
	Values    []string
	FetchedAt time.Time
}

// Connector is one passive OSINT source.
type Connector interface {
	Name() string
	RequiresKey() bool
	Configured() bool
	Lookup(ctx context.Context, target string) (Result, error)
	// LookupQuery searches with an arbitrary query expression. Implementations
	// that do not support free-form queries should return ErrNotConfigured.
	LookupQuery(ctx context.Context, query string) (Result, error)
}

const (
	// crt.sh documents ~5 requests/min per IP; this gap enforces it.
	crtShMinInterval   = 12 * time.Second
	defaultMinInterval = time.Second

	waybackLimit     = 500
	commonCrawlLimit = 500
)

// httpClient is the shared, bounded client every connector uses.
type httpClient struct {
	hc       *http.Client
	ua       string
	maxBytes int64
	offline  bool

	gaps map[string]time.Duration

	mu   sync.Mutex
	last map[string]time.Time
}

func newHTTPClient(env config.Env) *httpClient {
	timeout := time.Duration(env.WebTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	maxBytes := int64(env.WebMaxBytes)
	if maxBytes <= 0 {
		maxBytes = 2_000_000
	}
	ua := strings.TrimSpace(env.WebUserAgent)
	if ua == "" {
		ua = "forge/1.0"
	}
	return &httpClient{
		hc:       &http.Client{Timeout: timeout},
		ua:       ua,
		maxBytes: maxBytes,
		offline:  env.OfflineStrict,
		gaps: map[string]time.Duration{
			"crtsh":       crtShMinInterval,
			"wayback":     defaultMinInterval,
			"commoncrawl": defaultMinInterval,
			"urlscan":     defaultMinInterval,
			"github":      defaultMinInterval,
			"gitlab":      defaultMinInterval,
			"shodan":      defaultMinInterval,
			"fofa":        defaultMinInterval,
		},
		last: map[string]time.Time{},
	}
}

// preflight enforces the policy gate shared by every connector: offline-strict
// wins over everything, then an empty target is rejected.
func (c *httpClient) preflight(target string) error {
	if c.offline {
		return ErrOfflineStrict
	}
	if strings.TrimSpace(target) == "" {
		return ErrEmptyTarget
	}
	return nil
}

// wait enforces the per-source minimum interval. It is context-aware so a
// cancelled lookup does not sit out the full gap.
func (c *httpClient) wait(ctx context.Context, source string) error {
	gap, ok := c.gaps[source]
	if !ok {
		gap = defaultMinInterval
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if gap > 0 && !c.last[source].IsZero() {
		if d := gap - time.Since(c.last[source]); d > 0 {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	c.last[source] = time.Now()
	return nil
}

// get performs one bounded GET. The body is capped at maxBytes; an oversized
// response is rejected instead of being partially decoded.
func (c *httpClient) get(ctx context.Context, source, rawURL string, header http.Header) ([]byte, error) {
	if c.offline {
		return nil, ErrOfflineStrict
	}
	if err := c.wait(ctx, source); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	for k, vals := range header {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, &statusError{Code: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > c.maxBytes {
		return nil, errResponseTooLarge
	}
	return body, nil
}

// Registry is the ordered set of free connectors built from one Env.
type Registry struct {
	connectors []Connector
}

// NewRegistry builds every free connector. Keyed connectors are included but
// report Configured false until their credential is set.
func NewRegistry(env config.Env) *Registry {
	hc := newHTTPClient(env)
	return &Registry{connectors: []Connector{
		newCRTSh(env, hc),
		newWayback(env, hc),
		newCommonCrawl(env, hc),
		newURLScan(env, hc),
		newGitHub(env, hc),
		newGitLab(env, hc),
		newShodan(env, hc),
		newFofa(env, hc),
		// fofa-browser is not registered until CDP is implemented.
	}}
}

// Connectors returns the connectors in registration order.
func (r *Registry) Connectors() []Connector {
	return append([]Connector(nil), r.connectors...)
}

// Get returns the named connector, if registered.
func (r *Registry) Get(name string) (Connector, bool) {
	for _, c := range r.connectors {
		if c.Name() == name {
			return c, true
		}
	}
	return nil, false
}

// Names returns the registered connector names in order.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.connectors))
	for _, c := range r.connectors {
		names = append(names, c.Name())
	}
	return names
}

// normalizeHost lowercases a target and drops a scheme, path or trailing dot.
func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			h = u.Hostname()
		}
	}
	return strings.TrimSuffix(h, ".")
}

// dedupe drops empty and repeated values, preserving first-seen order.
func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

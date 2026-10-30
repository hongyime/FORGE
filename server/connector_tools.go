package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"forge/config"
	actool "forge/internal/norma/tool"
	"forge/server/connectors"
)

// connector_tools: the passive OSINT connectors from server/connectors, exposed
// as deterministic, read-only host tools (connector_crtsh, connector_wayback,
// ...). They are the free half of the recon ladder: no LLM call, no target
// contact, no credential required for the keyless sources.
//
// Layering (who owns the politeness):
//   - connectors package: per-provider floor (crt.sh 12s, others 1s), body cap,
//     timeout, offline-strict gate and the credential gate.
//   - this wrapper: the universal 1 req/sec-per-connector gate + jitter so a
//     burst of agent calls never produces a burst of traffic, plus a 60s result
//     cache so the same target is not queried twice inside one ladder step.
//
// Keyed connectors (urlscan, shodan) are inert without FORGE_*_API_KEY: the
// wrapper reports status "not_configured" and never enters the network path.
const (
	connectorToolPrefix      = "connector_"
	connectorToolMinInterval = time.Second
	connectorToolJitter      = 250 * time.Millisecond
	connectorToolCacheTTL    = 60 * time.Second
	connectorToolCacheMax    = 256
	connectorToolMaxValues   = 200
)

// connectorDefaultAgents is the default per-agent binding: the worker runs the
// recon ladder. Like the other read-only host tools it stays editable in the
// tool catalog UI.
var connectorDefaultAgents = []string{"worker"}

// connectorToolDescriptions is the agent-facing contract per connector. Kept
// here (not in the connectors package) because it is prompt-facing text.
var connectorToolDescriptions = map[string]string{
	"crtsh": "Passive subdomain discovery from Certificate Transparency logs (crt.sh) for a domain. " +
		"Deterministic and target-passive: it never contacts the target. Returns lowercased certificate names.",
	"wayback": "Historical captured URLs for a host from the Internet Archive CDX index. " +
		"Deterministic and passive. Returns archived URLs, deduplicated.",
	"commoncrawl": "URLs for a host from the Common Crawl index. Deterministic and passive. " +
		"Returns indexed URLs, deduplicated.",
	"urlscan": "Historical urlscan.io results for a domain. Requires FORGE_URLSCAN_API_KEY; " +
		"without the key the tool is an inert no-op that returns status not_configured and makes no request.",
	"github": "Public GitHub repository search for an organisation or keyword. Optional FORGE_GITHUB_TOKEN raises " +
		"the rate limit only. Passive; returns repository names with one-line descriptions.",
	"gitlab": "Public GitLab project search for a keyword. Optional FORGE_GITLAB_TOKEN raises the rate limit only. " +
		"Passive; returns project paths with one-line descriptions.",
	"shodan": "Shodan host intelligence for an IP, or subdomain enumeration for a domain. Requires " +
		"FORGE_SHODAN_API_KEY; without the key the tool is an inert no-op that returns status not_configured " +
		"and makes no request.",
}

// connectorToolResult is the whole tool payload. It never carries a raw response
// body, only normalized values and provenance.
type connectorToolResult struct {
	Source     string   `json:"source"`
	Target     string   `json:"target"`
	Status     string   `json:"status"`
	Configured bool     `json:"configured"`
	Count      int      `json:"count"`
	Values     []string `json:"values"`
	Truncated  bool     `json:"truncated,omitempty"`
	Cached     bool     `json:"cached,omitempty"`
	FetchedAt  string   `json:"fetched_at,omitempty"`
}

// connectorTools is the process-wide tool family. One instance keeps the rate
// gate and result cache alive across per-agent tool assembly.
var (
	connectorToolsOnce sync.Once
	connectorToolsList []actool.CoreTool
)

func connectorTools() []actool.CoreTool {
	connectorToolsOnce.Do(func() {
		connectorToolsList = connectorToolsWithEnv(config.LoadEnv())
	})
	return connectorToolsList
}

// connectorToolsWithEnv builds the family from an explicit env. Tests use it to
// point connectors at httptest servers and to force credentials off.
func connectorToolsWithEnv(env config.Env) []actool.CoreTool {
	reg := connectors.NewRegistry(env)
	items := reg.Connectors()
	out := make([]actool.CoreTool, 0, len(items))
	for _, c := range items {
		out = append(out, connectorTool(c, newConnectorGate(connectorToolMinInterval, connectorToolJitter, connectorToolCacheTTL)))
	}
	return out
}

func connectorTool(c connectors.Connector, gate *connectorGate) actool.CoreTool {
	name := connectorToolPrefix + c.Name()
	desc := connectorToolDescriptions[c.Name()]
	if desc == "" {
		desc = "Passive OSINT lookup via " + c.Name() + ". Deterministic and read-only; returns normalized values."
	}
	return roTool(name, desc, objSchema(map[string]any{
		"target": strParam("Domain, hostname, URL, organisation or IP to look up (connector-specific)"),
	}, "target"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var args struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(in, &args); err != nil {
			return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
		}
		target := strings.TrimSpace(args.Target)
		if target == "" {
			return actool.Errorf("target is required"), nil
		}
		if c.RequiresKey() && !c.Configured() {
			return jsonResult(connectorNotConfigured(c.Name(), target))
		}
		res, cached, err := gate.invoke(ctx, target, func(ctx context.Context) (connectors.Result, error) {
			return c.Lookup(ctx, target)
		})
		if err != nil {
			// A credential that vanished between the check and the call is still a
			// clean skip, not a failed ladder step.
			if errors.Is(err, connectors.ErrNotConfigured) {
				return jsonResult(connectorNotConfigured(c.Name(), target))
			}
			return actool.Errorf(fmt.Sprintf("%s lookup failed: %v", c.Name(), err)), nil
		}
		return jsonResult(connectorPayload(res, cached))
	})
}

func connectorNotConfigured(source, target string) connectorToolResult {
	return connectorToolResult{
		Source: source, Target: target, Status: "not_configured",
		Configured: false, Count: 0, Values: []string{},
	}
}

func connectorPayload(res connectors.Result, cached bool) connectorToolResult {
	values := res.Values
	truncated := false
	if len(values) > connectorToolMaxValues {
		values = values[:connectorToolMaxValues]
		truncated = true
	}
	if values == nil {
		values = []string{}
	}
	out := connectorToolResult{
		Source: res.Source, Target: res.Target, Status: "ok", Configured: true,
		Count: len(res.Values), Values: values, Truncated: truncated, Cached: cached,
	}
	if !res.FetchedAt.IsZero() {
		out.FetchedAt = res.FetchedAt.UTC().Format(time.RFC3339)
	}
	return out
}

// connectorCacheEntry is one cached answer for one target.
type connectorCacheEntry struct {
	result connectors.Result
	at     time.Time
}

// connectorGate serializes calls per connector and enforces the request floor,
// jitter and result cache. Serializing (rather than merely timing) is
// deliberate: a connector must never issue concurrent requests, which is also
// what makes the gate safe to hold across the lookup.
type connectorGate struct {
	minInterval time.Duration
	jitter      time.Duration
	ttl         time.Duration

	mu    sync.Mutex
	last  time.Time
	cache map[string]connectorCacheEntry

	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func newConnectorGate(minInterval, jitter, ttl time.Duration) *connectorGate {
	return &connectorGate{
		minInterval: minInterval,
		jitter:      jitter,
		ttl:         ttl,
		cache:       make(map[string]connectorCacheEntry),
		now:         time.Now,
		sleep:       sleepContext,
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// jitterFor returns a random delay in [0, jitter). It keeps a fixed cadence from
// looking like a machine even though the floor is exact.
func (g *connectorGate) jitterFor() time.Duration {
	if g.jitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(g.jitter)))
}

// invoke runs one lookup unless a fresh cached result exists. It returns the
// answer and whether it came from the cache.
func (g *connectorGate) invoke(ctx context.Context, target string, lookup func(context.Context) (connectors.Result, error)) (connectors.Result, bool, error) {
	key := connectorCacheKey(target)
	g.mu.Lock()
	defer g.mu.Unlock()

	if e, ok := g.cache[key]; ok && g.now().Sub(e.at) < g.ttl {
		return e.result, true, nil
	}
	if !g.last.IsZero() {
		wait := g.minInterval - g.now().Sub(g.last) + g.jitterFor()
		if wait > 0 {
			if err := g.sleep(ctx, wait); err != nil {
				return connectors.Result{}, false, err
			}
		}
	}
	res, err := lookup(ctx)
	g.last = g.now()
	if err != nil {
		return connectors.Result{}, false, err
	}
	if len(g.cache) >= connectorToolCacheMax {
		clear(g.cache) // shortcut: bounded memory, not an LRU, upgrade if a target set ever exceeds 256
	}
	entry := connectorCacheEntry{result: res, at: g.last}
	g.cache[key] = entry
	// Also cache under the connector's normalized target so "https://example.com/x"
	// and "Example.com." share one entry.
	if normalized := connectorCacheKey(res.Target); normalized != "" && normalized != key {
		g.cache[normalized] = entry
	}
	return res, false, nil
}

// connectorCacheKey is the cache identity of a target. It is deliberately
// cheap (case + trailing dot) rather than a full URL parser: the connectors own
// provider-specific normalization, and a near-miss only costs one extra request.
func connectorCacheKey(target string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
}

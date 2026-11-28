package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"forge/db"
	actool "forge/internal/norma/tool"
)

// This file implements `ptr_correlate`: bounded reverse/forward DNS
// correlation (PTR + A/AAAA) that pairs IPs and hostnames into the existing
// asset graph. It is a worker-bound host tool seeded through the tools table
// exactly like the other host tools, and it performs DNS queries only -- no
// HTTP, no shell, no writes outside the assets table.
//
// Pairing rules:
//   - An IP resolves through PTR to zero or more names. Each name is
//     forward-resolved; it is a CONFIRMED pair only when the forward answer
//     contains the original IP (the standard forward-confirmed reverse DNS
//     check). A PTR name that does not resolve back is still reported as a
//     correlation (confirmed=false) but never written to the asset graph.
//   - A hostname given directly is forward-resolved; the domain/address pair is
//     itself the confirmation, so it is written through the same upsert path
//     the rest of the asset graph uses (UpsertSubdomain links root_domain ->
//     subdomain -> ip and adds the IP's bound_domains).
//   - Re-running the tool is idempotent: the upsert path merges record values
//     and bound domains with DISTINCT, so no duplicate assets are created.
//
// Bounds (stated per the plan): a single call is capped by ptrLookupTimeout;
// PTR names per IP and forward addresses per name are capped by ptrMaxNames and
// ptrMaxAddrs so a hostile resolver cannot make one tool call unbounded.

const (
	ptrLookupTimeout = 5 * time.Second
	ptrMaxNames      = 8  // PTR names resolved per IP
	ptrMaxAddrs      = 16 // A/AAAA addresses kept per name
)

// ptrResolver is the DNS surface ptr_correlate needs. *net.Resolver implements
// it; tests substitute a deterministic fake.
type ptrResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ptrPair is one correlation outcome. Confirmed is true only when the pair was
// proven in the forward direction; unconfirmed names are PTR claims that did
// not resolve back and are reported without a graph write.
type ptrPair struct {
	Domain    string   `json:"domain"`
	IPs       []string `json:"ips,omitempty"`
	Confirmed bool     `json:"confirmed"`
	Source    string   `json:"source"` // "ptr" or "forward"
}

// ptrCorrelation is the tool result. Graph reports whether the confirmed pairs
// reached the asset graph ("recorded") or not ("skipped").
type ptrCorrelation struct {
	Input    string    `json:"input"`
	Kind     string    `json:"kind"` // "ip" or "domain"
	PTRNames []string  `json:"ptr_names,omitempty"`
	Forwards []string  `json:"forwards,omitempty"`
	Pairs    []ptrPair `json:"pairs"`
	Graph    string    `json:"graph"`
	Note     string    `json:"note,omitempty"`
}

// ptrCorrelator holds the resolver and the asset store. A nil assets store
// keeps the DNS work and skips the graph write (used by resolver-only tests and
// when the server has no database yet).
type ptrCorrelator struct {
	res     ptrResolver
	assets  *db.AssetStore
	sink    func(domain string)
	timeout time.Duration
}

// correlate performs the DNS work within one bounded context and records the
// confirmed pairs. It returns an error only for invalid input or a lookup that
// failed for a reason other than "no record": absence of PTR/address records is
// a normal outcome reported in Note.
func (c *ptrCorrelator) correlate(ctx context.Context, ip, domain string) (ptrCorrelation, error) {
	ip = strings.TrimSpace(ip)
	domain = db.DomainKey(domain)
	if ip == "" && domain == "" {
		return ptrCorrelation{}, fmt.Errorf("ip or domain is required")
	}
	if ip != "" && net.ParseIP(ip) == nil {
		return ptrCorrelation{}, fmt.Errorf("ip %q is not an IPv4/IPv6 address", ip)
	}
	if domain != "" && (net.ParseIP(domain) != nil || !validPayloadHost(domain)) {
		return ptrCorrelation{}, fmt.Errorf("domain %q is not a valid hostname", domain)
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = ptrLookupTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out := ptrCorrelation{Pairs: []ptrPair{}, Graph: "skipped"}
	if ip != "" {
		out.Kind = "ip"
		out.Input = ip
		names, err := c.reverse(ctx, ip)
		if err != nil {
			return out, err
		}
		out.PTRNames = names
		if len(names) == 0 {
			out.Note = "no PTR record"
		}
		for _, name := range names {
			ips, ferr := c.forward(ctx, name)
			if ferr != nil {
				if isDNSError(ferr) {
					out.Pairs = append(out.Pairs, ptrPair{Domain: name, Source: "ptr"})
					continue
				}
				return out, ferr
			}
			out.Pairs = append(out.Pairs, ptrPair{
				Domain:    name,
				IPs:       ips,
				Confirmed: containsString(ips, ip),
				Source:    "ptr",
			})
		}
	}
	if domain != "" {
		if out.Kind == "" {
			out.Kind = "domain"
			out.Input = domain
		}
		ips, err := c.forward(ctx, domain)
		if err != nil && !isDNSError(err) {
			return out, err
		}
		if len(ips) == 0 {
			out.Note = joinNote(out.Note, "domain does not resolve")
		}
		out.Forwards = ips
		out.Pairs = append(out.Pairs, ptrPair{
			Domain:    domain,
			IPs:       ips,
			Confirmed: len(ips) > 0,
			Source:    "forward",
		})
	}
	if c.assets != nil {
		wrote, err := c.record(out.Pairs)
		if err != nil {
			return out, err
		}
		if wrote > 0 {
			out.Graph = "recorded"
		}
	}
	return out, nil
}

// reverse returns the normalized, capped PTR names for an address. "No such
// host" is an empty answer, not an error.
func (c *ptrCorrelator) reverse(ctx context.Context, ip string) ([]string, error) {
	names, err := c.res.LookupAddr(ctx, ip)
	if err != nil {
		if isTimeout(err) {
			return nil, err
		}
		if isDNSError(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, raw := range names {
		name := db.DomainKey(raw)
		if name == "" || !validPayloadHost(name) || net.ParseIP(name) != nil {
			continue
		}
		if containsString(out, name) {
			continue
		}
		out = append(out, name)
		if len(out) >= ptrMaxNames {
			break
		}
	}
	return out, nil
}

// forward returns the capped, deduplicated A/AAAA addresses for a name.
func (c *ptrCorrelator) forward(ctx context.Context, host string) ([]string, error) {
	addrs, err := c.res.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		s := a.IP.String()
		if containsString(out, s) {
			continue
		}
		out = append(out, s)
		if len(out) >= ptrMaxAddrs {
			break
		}
	}
	return out, nil
}

// record writes confirmed pairs through the existing asset upsert path: one
// subdomain row per (domain, address family) carrying the resolved addresses as
// record values. UpsertSubdomain already creates the root_domain and IP assets
// and adds the domain to each IP's bound_domains, so there is no second graph
// model here. It returns the number of pairs written.
func (c *ptrCorrelator) record(pairs []ptrPair) (int, error) {
	wrote := 0
	for _, p := range pairs {
		if !p.Confirmed || len(p.IPs) == 0 {
			continue
		}
		var v4, v6 []string
		for _, raw := range p.IPs {
			parsed := net.ParseIP(raw)
			if parsed == nil {
				continue
			}
			if parsed.To4() != nil {
				v4 = append(v4, raw)
			} else {
				v6 = append(v6, raw)
			}
		}
		for _, fam := range []struct {
			recordType string
			values     []string
		}{{"A", v4}, {"AAAA", v6}} {
			if len(fam.values) == 0 {
				continue
			}
			if _, err := c.assets.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain:      p.Domain,
				RecordType:  fam.recordType,
				RecordValue: fam.values,
			}); err != nil {
				return wrote, fmt.Errorf("record %s %s: %w", fam.recordType, p.Domain, err)
			}
			wrote++
		}
	}
	if c.sink != nil {
		for _, p := range pairs {
			if p.Confirmed && len(p.IPs) > 0 && p.Domain != "" {
				c.sink(p.Domain)
			}
		}
	}
	return wrote, nil
}

// isDNSError reports "no such host" style answers (NXDOMAIN / NODATA), which
// are legitimate negative results rather than failures.
func isDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// isTimeout distinguishes a deadline/cancellation from a real failure so the
// timeout path surfaces an error instead of an empty result.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && (dnsErr.IsTimeout || dnsErr.IsTemporary)
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// ptrAssets returns the asset store, or nil when the server has no database
// (the DNS result is still returned, the graph write is skipped).
func (s *Server) ptrAssets() *db.AssetStore {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}

// ptrCorrelateTools is the host tool set for PTR/A/AAAA correlation.
func (s *Server) ptrCorrelateTools() []actool.CoreTool {
	return []actool.CoreTool{s.ptrCorrelateTool()}
}

// ptrCorrelateTool returns `ptr_correlate` bound to the default net.Resolver.
func (s *Server) ptrCorrelateTool() actool.CoreTool {
	return s.ptrCorrelateToolWith(net.DefaultResolver)
}

// ptrCorrelateToolWith builds the tool around an injectable resolver so tests
// exercise the real pairing/recording path without network access.
func (s *Server) ptrCorrelateToolWith(res ptrResolver) actool.CoreTool {
	return wrTool("ptr_correlate",
		"Bounded PTR/A/AAAA correlation (DNS only, no HTTP). "+
			"With ip: reverse-resolve it (PTR), then forward-resolve each returned name; a name is a confirmed pair only when it resolves back to that IP, and unconfirmed PTR names are reported without a graph link. "+
			"With domain: forward-resolve A/AAAA and pair the domain with each address. "+
			"Confirmed pairs are written into the asset graph through the existing subdomain/IP upsert path (idempotent, no duplicates). "+
			"Returns {ptr_names, forwards, pairs[{domain, ips, confirmed, source}], graph, note}. "+
			"Record conclusions with record_fact and keep provenance=ptr_correlate.",
		objSchema(map[string]any{
			"ip":     strParam("IPv4/IPv6 address to reverse-resolve (PTR)"),
			"domain": strParam("Hostname to forward-resolve (A/AAAA)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IP     string `json:"ip"`
				Domain string `json:"domain"`
			}
			_ = json.Unmarshal(in, &a)
			var sink func(domain string)
			if s != nil {
				sink = func(domain string) {
					s.enqueueDiscoveredTargets([]string{domain}, "subdomain")
				}
			}
			c := &ptrCorrelator{res: res, assets: s.ptrAssets(), timeout: ptrLookupTimeout, sink: sink}
			out, err := c.correlate(ctx, a.IP, a.Domain)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

// seedPTRCorrelate seeds the tool into the tools table (first-insert only, like
// the other host tools) and default-binds it to the worker. Re-running is a
// no-op, so a user-edited binding is never overwritten on restart.
func (s *Server) seedPTRCorrelate() error {
	for _, t := range s.ptrCorrelateTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{"worker"})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

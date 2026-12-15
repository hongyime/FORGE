// Package ptr performs bounded PTR/A/AAAA correlation (forward-confirmed
// reverse DNS) and records confirmed pairs into the asset graph through the
// shared db upsert path. DNS only: no HTTP, no shell.
package ptr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"forge/db"
)

const (
	LookupTimeout = 5 * time.Second
	maxNames      = 8  // PTR names resolved per IP
	maxAddrs      = 16 // A/AAAA addresses kept per name
)

// Resolver is the DNS surface ptr_correlate needs. *net.Resolver implements
// it; tests substitute a deterministic fake.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Pair is one correlation outcome. Confirmed is true only when the pair was
// proven in the forward direction; unconfirmed names are PTR claims that did
// not resolve back and are reported without a graph write.
type Pair struct {
	Domain    string   `json:"domain"`
	IPs       []string `json:"ips,omitempty"`
	Confirmed bool     `json:"confirmed"`
	Source    string   `json:"source"` // "ptr" or "forward"
}

// Correlation is the tool result. Graph reports whether the confirmed pairs
// reached the asset graph ("recorded") or not ("skipped").
type Correlation struct {
	Input    string   `json:"input"`
	Kind     string   `json:"kind"` // "ip" or "domain"
	PTRNames []string `json:"ptr_names,omitempty"`
	Forwards []string `json:"forwards,omitempty"`
	Pairs    []Pair   `json:"pairs"`
	Graph    string   `json:"graph"`
	Note     string   `json:"note,omitempty"`
}

// Correlator holds the resolver and the asset store. A nil assets store
// keeps the DNS work and skips the graph write (used by resolver-only tests and
// when the server has no database yet).
type Correlator struct {
	res     Resolver
	assets  *db.AssetStore
	sink    func(domain string)
	timeout time.Duration
}

// correlate performs the DNS work within one bounded context and records the
// confirmed pairs. It returns an error only for invalid input or a lookup that
// failed for a reason other than "no record": absence of PTR/address records is
// a normal outcome reported in Note.
func (c *Correlator) Correlate(ctx context.Context, ip, domain string) (Correlation, error) {
	ip = strings.TrimSpace(ip)
	domain = db.DomainKey(domain)
	if ip == "" && domain == "" {
		return Correlation{}, fmt.Errorf("ip or domain is required")
	}
	if ip != "" && net.ParseIP(ip) == nil {
		return Correlation{}, fmt.Errorf("ip %q is not an IPv4/IPv6 address", ip)
	}
	if domain != "" && (net.ParseIP(domain) != nil || !ValidPayloadHost(domain)) {
		return Correlation{}, fmt.Errorf("domain %q is not a valid hostname", domain)
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = LookupTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out := Correlation{Pairs: []Pair{}, Graph: "skipped"}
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
					out.Pairs = append(out.Pairs, Pair{Domain: name, Source: "ptr"})
					continue
				}
				return out, ferr
			}
			out.Pairs = append(out.Pairs, Pair{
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
		out.Pairs = append(out.Pairs, Pair{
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
func (c *Correlator) reverse(ctx context.Context, ip string) ([]string, error) {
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
		if name == "" || !ValidPayloadHost(name) || net.ParseIP(name) != nil {
			continue
		}
		if containsString(out, name) {
			continue
		}
		out = append(out, name)
		if len(out) >= maxNames {
			break
		}
	}
	return out, nil
}

// forward returns the capped, deduplicated A/AAAA addresses for a name.
func (c *Correlator) forward(ctx context.Context, host string) ([]string, error) {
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
		if len(out) >= maxAddrs {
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
func (c *Correlator) record(pairs []Pair) (int, error) {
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

// New builds a Correlator. A nil assets store keeps the DNS work and skips
// the graph write; a nil sink disables discovery enqueueing.
func New(res Resolver, assets *db.AssetStore, sink func(domain string), timeout time.Duration) *Correlator {
	return &Correlator{res: res, assets: assets, sink: sink, timeout: timeout}
}

const (
	maxHostLen  = 253
	maxLabelLen = 63
)

// ValidPayloadHost accepts a bare IPv4/IPv6 literal or a DNS hostname. It
// rejects whitespace and shell metacharacters so a hostile model-supplied host
// cannot change the meaning of the rendered template.
func ValidPayloadHost(h string) bool {
	if h == "" || len(h) > maxHostLen {
		return false
	}
	if strings.ContainsAny(h, " \t\r\n'\"`$;&|<>(){}[]\\/") {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, label := range strings.Split(h, ".") {
		if !validHostLabel(label) {
			return false
		}
	}
	return true
}

func validHostLabel(label string) bool {
	if label == "" || len(label) > maxLabelLen {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

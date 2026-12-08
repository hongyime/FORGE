package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// selfscanScopeEnv names the operator-attested scope file for vulnerability-first
// self-scanning. Each non-empty, non-comment line is one of:
//
//	192.0.2.0/24        a CIDR you own/operate (your ASN's netblocks)
//	2001:db8::/32       an IPv6 CIDR
//	192.0.2.10          a bare IP (treated as /32)
//	AS64496             an autonomous system you own (expanded via whois, best effort)
//	app.example.com     a bug-bounty / engagement hostname (resolved to its IPs)
//
// With no scope file, or an empty one, the self-scan source is completely inert.
// This file is the authorization gate: self-scan only ever probes and emits
// addresses contained in this scope, which keeps it in the same category as
// scoped attack-surface management (your own ranges, a program's declared scope)
// rather than untargeted internet scanning.
const selfscanScopeEnv = "FORGE_SELFSCAN_SCOPE"

// selfscanDefaultScopeFile is auto-loaded (relative to the working dir, i.e.
// /app/feed/selfscan-scope.txt in the container, which is bind-mounted) when
// FORGE_SELFSCAN_SCOPE is unset. The file is re-read every discovery cycle, so
// editing it takes effect on the next cycle with no restart. A missing file
// keeps the source inert.
const selfscanDefaultScopeFile = "feed/selfscan-scope.txt"

// selfscanCTMaxEnv caps how many subdomains a single `*.domain` wildcard entry
// expands to via Certificate Transparency logs.
const selfscanCTMaxEnv = "FORGE_SELFSCAN_CT_MAX"

const selfscanCTMaxDefault = 300

// selfscanScope is the resolved authorization boundary. prefixes holds every
// CIDR (your netblocks, expanded ASNs, and resolved bug-bounty IPs); domains
// keeps the attested hostnames for provenance.
type selfscanScope struct {
	prefixes []netip.Prefix
	domains  []string
}

// scopeResolvers makes DNS resolution, ASN expansion and wildcard subdomain
// discovery injectable for tests.
type scopeResolvers struct {
	resolveIPs   func(ctx context.Context, host string) ([]netip.Addr, error)
	expandASN    func(ctx context.Context, asn string) ([]netip.Prefix, error)
	expandCTLogs func(ctx context.Context, domain string) ([]string, error)
}

func defaultScopeResolvers() scopeResolvers {
	return scopeResolvers{
		resolveIPs: func(ctx context.Context, host string) ([]netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			out := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				out = append(out, ip.Unmap())
			}
			return out, nil
		},
		expandASN:    expandASNViaWhois,
		expandCTLogs: expandCTLogsViaCrtsh,
	}
}

// selfscanScopePath returns the scope file to load: the explicit env override
// if set, else the well-known default file when it exists, else empty (inert).
func selfscanScopePath() string {
	if p := strings.TrimSpace(os.Getenv(selfscanScopeEnv)); p != "" {
		return p
	}
	if _, err := os.Stat(selfscanDefaultScopeFile); err == nil {
		return selfscanDefaultScopeFile
	}
	return ""
}

// loadSelfscanScope parses the scope file at path. A missing file is not an
// error: it yields an empty (inert) scope. Unparseable lines are skipped so one
// bad entry never disables the whole scope.
func loadSelfscanScope(ctx context.Context, path string, res scopeResolvers) (*selfscanScope, error) {
	sc := &selfscanScope{}
	if strings.TrimSpace(path) == "" {
		return sc, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return sc, nil
		}
		return sc, err
	}
	defer f.Close()

	seen := make(map[string]struct{})
	addPrefix := func(p netip.Prefix) {
		p = p.Masked()
		if _, dup := seen[p.String()]; dup {
			return
		}
		seen[p.String()] = struct{}{}
		sc.prefixes = append(sc.prefixes, p)
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexAny(line, " \t#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}

		// CIDR.
		if p, err := netip.ParsePrefix(line); err == nil {
			addPrefix(p)
			continue
		}
		// Bare IP -> host prefix.
		if addr, err := netip.ParseAddr(line); err == nil {
			addPrefix(netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		// ASN.
		if isASNToken(line) {
			if res.expandASN != nil {
				prefixes, err := res.expandASN(ctx, strings.ToUpper(line))
				if err == nil {
					for _, p := range prefixes {
						addPrefix(p)
					}
				}
			}
			continue
		}
		// Hostname (bug-bounty / engagement asset). A leading "*." expands to
		// subdomains via Certificate Transparency logs so a whole program's
		// surface is one line; each resolved host becomes an in-scope /32·/128.
		wildcard := strings.HasPrefix(line, "*.")
		base := strings.TrimPrefix(line, "*.")
		sc.domains = append(sc.domains, line)

		hosts := []string{base}
		if wildcard && res.expandCTLogs != nil {
			if subs, err := res.expandCTLogs(ctx, base); err == nil {
				hosts = append(hosts, subs...)
			}
		}
		resolved := make(map[string]struct{})
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if _, dup := resolved[h]; dup {
				continue
			}
			resolved[h] = struct{}{}
			if res.resolveIPs == nil {
				continue
			}
			addrs, err := res.resolveIPs(ctx, h)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				a = a.Unmap()
				addPrefix(netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return sc, scanner.Err()
}

func isASNToken(s string) bool {
	up := strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(up, "AS") || len(up) < 3 {
		return false
	}
	for _, r := range up[2:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// configured reports whether any scope has been attested.
func (sc *selfscanScope) configured() bool {
	return sc != nil && (len(sc.prefixes) > 0 || len(sc.domains) > 0)
}

// contains reports whether ip falls inside the attested scope.
func (sc *selfscanScope) contains(ip netip.Addr) bool {
	if sc == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range sc.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// containsHost reports whether a host or host:port string is in scope. A
// non-IP host is out of scope (self-scan works on resolved addresses only).
func (sc *selfscanScope) containsHost(s string) bool {
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	return sc.contains(addr)
}

// enumerateIPs returns up to max in-scope addresses to probe, iterating each
// prefix. Host prefixes (/32, /128) contribute their single address; larger
// prefixes are walked from the network address up to the cap. IPv6 prefixes
// wider than a /120 are skipped (too large to enumerate) unless they are host
// routes.
func (sc *selfscanScope) enumerateIPs(max int) []netip.Addr {
	if sc == nil || max <= 0 {
		return nil
	}
	out := make([]netip.Addr, 0, max)
	seen := make(map[netip.Addr]struct{})
	for _, p := range sc.prefixes {
		if len(out) >= max {
			break
		}
		if p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() < 120 && p.Bits() != p.Addr().BitLen() {
			continue // refuse to walk a huge IPv6 range
		}
		addr := p.Masked().Addr()
		for p.Contains(addr) {
			if len(out) >= max {
				break
			}
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				out = append(out, addr)
			}
			next := addr.Next()
			if !next.IsValid() {
				break
			}
			addr = next
		}
	}
	return out
}

// expandASNViaWhois expands an ASN to its announced route prefixes using the
// RADb whois mirror. It is best effort: if the whois binary is absent or the
// query fails, it returns no prefixes and no error, so an ASN entry simply
// contributes nothing (the operator can list CIDRs directly instead).
func expandASNViaWhois(ctx context.Context, asn string) ([]netip.Prefix, error) {
	whoisPath, err := exec.LookPath("whois")
	if err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, whoisPath, "-h", "whois.radb.net", "--", fmt.Sprintf("-i origin %s", strings.ToUpper(asn)))
	out, err := cmd.Output()
	if err != nil {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		var val string
		switch {
		case strings.HasPrefix(line, "route:"):
			val = strings.TrimSpace(strings.TrimPrefix(line, "route:"))
		case strings.HasPrefix(line, "route6:"):
			val = strings.TrimSpace(strings.TrimPrefix(line, "route6:"))
		default:
			continue
		}
		if p, err := netip.ParsePrefix(val); err == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return prefixes, nil
}

// expandCTLogsViaCrtsh discovers subdomains of domain from Certificate
// Transparency logs via crt.sh. Best effort: a failure returns no hosts and no
// error, so a wildcard entry still contributes its base domain. Results are
// restricted to the domain, de-wildcarded, de-duplicated and capped.
func expandCTLogsViaCrtsh(ctx context.Context, domain string) ([]string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	endpoint := "https://crt.sh/?q=%25." + url.QueryEscape(domain) + "&output=json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil
	}
	req.Header.Set("User-Agent", "forge-selfscan")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, nil
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, nil
	}

	maxHosts := selfscanCTMaxDefault
	if raw := strings.TrimSpace(os.Getenv(selfscanCTMaxEnv)); raw != "" {
		if n, perr := parsePositiveInt(raw); perr == nil {
			maxHosts = n
		}
	}
	suffix := "." + domain
	seen := make(map[string]struct{})
	var hosts []string
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSpace(name))
			name = strings.TrimPrefix(name, "*.")
			if name == "" || strings.ContainsAny(name, " *") {
				continue
			}
			if name != domain && !strings.HasSuffix(name, suffix) {
				continue
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			hosts = append(hosts, name)
			if len(hosts) >= maxHosts {
				return hosts, nil
			}
		}
	}
	return hosts, nil
}

func parsePositiveInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	if err != nil {
		return 0, err
	}
	if n <= 0 {
		return 0, fmt.Errorf("not positive")
	}
	return n, nil
}

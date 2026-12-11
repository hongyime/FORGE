package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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
// /app/feed/scope.txt in the container, which is bind-mounted) when
// FORGE_SELFSCAN_SCOPE is unset. The file is re-read every discovery cycle, so
// editing it takes effect on the next cycle with no restart. A missing file
// keeps the source inert.
const selfscanDefaultScopeFile = "feed/scope.txt"

// selfscanCTMaxEnv caps how many subdomains a single `*.domain` wildcard entry
// expands to via Certificate Transparency logs.
const selfscanCTMaxEnv = "FORGE_SELFSCAN_CT_MAX"

const selfscanCTMaxDefault = 300

const (
	selfscanASNConcEnv     = "FORGE_SELFSCAN_ASN_CONC"
	selfscanASNCacheEnv    = "FORGE_SELFSCAN_CACHE_FILE"
	selfscanCursorStateKey = "selfscan-cidr:cursor"

	selfscanASNConcDefault      = 8
	selfscanASNConcMax          = 32
	selfscanASNCacheTTL         = 24 * time.Hour
	selfscanASNCacheNegativeTTL = 5 * time.Minute
	selfscanASNCacheVersion     = 1
)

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
	afterLoad    func()
}

func defaultScopeResolvers() scopeResolvers {
	cache := newSelfscanASNCache(selfscanASNCachePath())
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
		expandASN:    cache.expand,
		expandCTLogs: expandCTLogsViaCrtsh,
		afterLoad:    cache.flush,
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
	var tokens []string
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
		tokens = append(tokens, line)
	}
	scanErr := scanner.Err()
	asnPrefixes := expandScopeASNs(ctx, res, tokens)

	for _, line := range tokens {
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
			for _, p := range asnPrefixes[strings.ToUpper(line)] {
				addPrefix(p)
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
	if res.afterLoad != nil {
		res.afterLoad()
	}
	return sc, scanErr
}

func selfscanASNConcurrency() int {
	n := selfscanEnvInt(selfscanASNConcEnv, selfscanASNConcDefault)
	if n < 1 {
		return selfscanASNConcDefault
	}
	if n > selfscanASNConcMax {
		return selfscanASNConcMax
	}
	return n
}

// expandScopeASNs expands each unique ASN token once, with bounded concurrency,
// while loadSelfscanScope still applies results in original scope-file order.
func expandScopeASNs(ctx context.Context, res scopeResolvers, tokens []string) map[string][]netip.Prefix {
	out := make(map[string][]netip.Prefix)
	if res.expandASN == nil {
		return out
	}
	seen := make(map[string]struct{})
	var jobs []string
	for _, token := range tokens {
		if !isASNToken(token) {
			continue
		}
		asn := strings.ToUpper(token)
		if _, dup := seen[asn]; dup {
			continue
		}
		seen[asn] = struct{}{}
		jobs = append(jobs, asn)
	}
	if len(jobs) == 0 {
		return out
	}
	conc := selfscanASNConcurrency()
	if conc > len(jobs) {
		conc = len(jobs)
	}
	jobsCh := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for asn := range jobsCh {
				if ctx.Err() != nil {
					continue
				}
				prefixes, err := res.expandASN(ctx, asn)
				if err != nil {
					continue
				}
				mu.Lock()
				out[asn] = prefixes
				mu.Unlock()
			}
		}()
	}
	for _, asn := range jobs {
		if ctx.Err() != nil {
			break
		}
		jobsCh <- asn
	}
	close(jobsCh)
	wg.Wait()
	return out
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

// selfscanCursor is a resumable position in canonical expanded-prefix order.
type selfscanCursor struct {
	Fingerprint string `json:"fingerprint"`
	Round       uint64 `json:"round"`
	PrefixIndex int    `json:"prefix_index"`
	Offset      string `json:"offset"`
}

func (sc *selfscanScope) fingerprint() string {
	h := sha256.New()
	if sc != nil {
		for _, p := range sc.prefixes {
			h.Write([]byte(p.Masked().String()))
			h.Write([]byte{'\n'})
		}
		for _, d := range sc.domains {
			h.Write([]byte("#"))
			h.Write([]byte(d))
			h.Write([]byte{'\n'})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func prefixAddressCount(p netip.Prefix) *big.Int {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits < 0 {
		hostBits = 0
	}
	return new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
}

func parseCursorOffset(s string) (*big.Int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return big.NewInt(0), true
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok || v.Sign() < 0 {
		return nil, false
	}
	return v, true
}

func addPrefixOffset(addr netip.Addr, offset *big.Int) (netip.Addr, bool) {
	if !addr.IsValid() || offset == nil || offset.Sign() < 0 {
		return netip.Addr{}, false
	}
	if offset.Sign() == 0 {
		return addr, true
	}
	if addr.Is4() {
		b := addr.As4()
		v := new(big.Int).SetBytes(b[:])
		v.Add(v, offset)
		if v.BitLen() > 32 {
			return netip.Addr{}, false
		}
		var out [4]byte
		bs := v.Bytes()
		copy(out[len(out)-len(bs):], bs)
		return netip.AddrFrom4(out), true
	}
	b := addr.As16()
	v := new(big.Int).SetBytes(b[:])
	v.Add(v, offset)
	if v.BitLen() > 128 {
		return netip.Addr{}, false
	}
	var out [16]byte
	bs := v.Bytes()
	copy(out[len(out)-len(bs):], bs)
	return netip.AddrFrom16(out), true
}

// enumerateIPsCursor returns the next max addresses from cur and the following
// cursor. Unlike enumerateIPs, it streams huge IPv6 prefixes by offset.
func (sc *selfscanScope) enumerateIPsCursor(cur selfscanCursor, max int) ([]netip.Addr, selfscanCursor) {
	fp := sc.fingerprint()
	start := selfscanCursor{Fingerprint: fp, Round: 1, Offset: "0"}
	if sc == nil || max <= 0 || len(sc.prefixes) == 0 {
		return nil, start
	}
	offset := big.NewInt(0)
	if cur.Fingerprint == fp && cur.Round >= 1 && cur.PrefixIndex >= 0 && cur.PrefixIndex <= len(sc.prefixes) {
		if parsed, ok := parseCursorOffset(cur.Offset); ok {
			start = cur
			offset = parsed
		}
	}
	if start.Round < 1 {
		start.Round = 1
	}
	if start.PrefixIndex == len(sc.prefixes) {
		start.PrefixIndex = 0
		start.Round++
		offset.SetInt64(0)
	}
	for start.PrefixIndex < len(sc.prefixes) {
		p := sc.prefixes[start.PrefixIndex].Masked()
		if offset.Cmp(prefixAddressCount(p)) < 0 {
			break
		}
		start.PrefixIndex++
		offset.SetInt64(0)
	}
	if start.PrefixIndex >= len(sc.prefixes) {
		start.PrefixIndex = 0
		start.Round++
		offset.SetInt64(0)
	}

	out := make([]netip.Addr, 0, max)
	seen := make(map[netip.Addr]struct{})
	idx := start.PrefixIndex
	for idx < len(sc.prefixes) && len(out) < max {
		p := sc.prefixes[idx].Masked()
		count := prefixAddressCount(p)
		for offset.Cmp(count) < 0 && len(out) < max {
			addr, ok := addPrefixOffset(p.Addr(), offset)
			offset.Add(offset, big.NewInt(1))
			if !ok || !p.Contains(addr) {
				continue
			}
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
		if len(out) >= max {
			break
		}
		idx++
		offset.SetInt64(0)
	}
	if idx >= len(sc.prefixes) {
		return out, selfscanCursor{Fingerprint: fp, Round: start.Round + 1, PrefixIndex: 0, Offset: "0"}
	}
	return out, selfscanCursor{Fingerprint: fp, Round: start.Round, PrefixIndex: idx, Offset: offset.String()}
}

type selfscanASNCacheEntry struct {
	FetchedAt     time.Time `json:"fetched_at"`
	Prefixes      []string  `json:"prefixes,omitempty"`
	NegativeUntil time.Time `json:"negative_until,omitempty"`
}

type selfscanASNCacheFile struct {
	Version int                              `json:"version"`
	Entries map[string]selfscanASNCacheEntry `json:"entries"`
}

type selfscanASNCache struct {
	mu      sync.Mutex
	path    string
	entries map[string]selfscanASNCacheEntry
	dirty   bool
}

func selfscanASNCachePath() string {
	if v := strings.TrimSpace(os.Getenv(selfscanASNCacheEnv)); v != "" {
		if v == "off" || v == "memory" {
			return ""
		}
		return v
	}
	return filepath.Join("data", "selfscan-asn-cache.json")
}

func newSelfscanASNCache(path string) *selfscanASNCache {
	c := &selfscanASNCache{path: path, entries: make(map[string]selfscanASNCacheEntry)}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var f selfscanASNCacheFile
			if json.Unmarshal(data, &f) == nil && f.Version == selfscanASNCacheVersion && f.Entries != nil {
				c.entries = f.Entries
			}
		}
	}
	return c
}

func (c *selfscanASNCache) get(asn string, now time.Time) ([]netip.Prefix, bool) {
	if c == nil {
		return nil, false
	}
	key := strings.ToUpper(asn)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if !e.NegativeUntil.IsZero() && now.Before(e.NegativeUntil) {
		return nil, true
	}
	if e.FetchedAt.IsZero() || now.Sub(e.FetchedAt) >= selfscanASNCacheTTL {
		delete(c.entries, key)
		return nil, false
	}
	prefixes := make([]netip.Prefix, 0, len(e.Prefixes))
	for _, s := range e.Prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			delete(c.entries, key)
			return nil, false
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, true
}

func (c *selfscanASNCache) putSuccess(asn string, prefixes []netip.Prefix, now time.Time) {
	if c == nil {
		return
	}
	key := strings.ToUpper(asn)
	strs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		strs = append(strs, p.Masked().String())
	}
	c.mu.Lock()
	c.entries[key] = selfscanASNCacheEntry{FetchedAt: now, Prefixes: strs}
	c.dirty = true
	c.mu.Unlock()
}

func (c *selfscanASNCache) putNegative(asn string, now time.Time) {
	if c == nil {
		return
	}
	key := strings.ToUpper(asn)
	c.mu.Lock()
	c.entries[key] = selfscanASNCacheEntry{NegativeUntil: now.Add(selfscanASNCacheNegativeTTL)}
	c.dirty = true
	c.mu.Unlock()
}

func (c *selfscanASNCache) expand(ctx context.Context, asn string) ([]netip.Prefix, error) {
	key := strings.ToUpper(asn)
	if prefixes, ok := c.get(key, time.Now()); ok {
		return prefixes, nil
	}
	prefixes, cacheable, _ := expandASNViaWhoisStatus(ctx, key)
	if cacheable {
		c.putSuccess(key, prefixes, time.Now())
	} else {
		c.putNegative(key, time.Now())
	}
	return prefixes, nil
}

func (c *selfscanASNCache) flush() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if !c.dirty || c.path == "" {
		c.mu.Unlock()
		return
	}
	entries := make(map[string]selfscanASNCacheEntry, len(c.entries))
	for k, e := range c.entries {
		if !e.FetchedAt.IsZero() {
			entries[k] = e
		}
	}
	path := c.path
	c.mu.Unlock()

	data, err := json.Marshal(selfscanASNCacheFile{Version: selfscanASNCacheVersion, Entries: entries})
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".selfscan-asn-cache-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return
	}
	c.mu.Lock()
	c.dirty = false
	c.mu.Unlock()
}

// expandASNViaWhoisStatus is best-effort RADb expansion; cacheable is true only
// when whois ran successfully, including a successful empty result.
func expandASNViaWhoisStatus(ctx context.Context, asn string) ([]netip.Prefix, bool, error) {
	whoisPath, err := exec.LookPath("whois")
	if err != nil {
		return nil, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, whoisPath, "-h", "whois.radb.net", "--", fmt.Sprintf("-i origin %s", strings.ToUpper(asn)))
	out, err := cmd.Output()
	if err != nil {
		return nil, false, nil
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
	return prefixes, true, nil
}

func expandASNViaWhois(ctx context.Context, asn string) ([]netip.Prefix, error) {
	prefixes, _, _ := expandASNViaWhoisStatus(ctx, asn)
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

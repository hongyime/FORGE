package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Vulnerability-first self-scan: the free, do-it-ourselves counterpart to the
// paid shodan-cidr / fofa-cidr sources. Instead of querying a paid exposure
// index for hosts matching a known-exploited CVE, it scans the operator's own
// attested scope (selfscanScope) with a bounded TCP pre-scan and confirms with
// nuclei, then feeds confirmed hosts into the target feed tagged with the CVE
// so the ladder jumps straight to the vuln/exploit phase.
//
// It reuses the existing KEV prioritiser (kev:queue) for "what to hunt" and
// enqueueFeedItem for "where results go". It is inert unless a scope file is
// configured, and every emitted host is re-checked against scope.

const (
	selfscanMaxHostsEnv = "FORGE_SELFSCAN_MAX_HOSTS" // cap IPs pre-scanned per cycle
	selfscanMaxCVEsEnv  = "FORGE_SELFSCAN_MAX_CVES"  // cap CVEs confirmed per cycle
	selfscanPortsEnv    = "FORGE_SELFSCAN_PORTS"     // TCP ports to pre-scan
	selfscanDialConcEnv = "FORGE_SELFSCAN_DIAL_CONC" // concurrent dials

	selfscanDefaultMaxHosts = 4096
	selfscanDefaultMaxCVEs  = 25
	selfscanDefaultPorts    = "80,443,8080,8443"
	selfscanDefaultDialConc = 100
	selfscanDialTimeout     = 2 * time.Second
	selfscanNucleiTimeout   = 10 * time.Minute
)

// selfscanNucleiRunner runs nuclei and returns raw JSONL output; overridable in
// tests so the source can be exercised without the binary or the network.
var selfscanNucleiRunner = func(ctx context.Context, targetsFile string, cveIDs []string) ([]byte, error) {
	nucleiPath, err := exec.LookPath("nuclei")
	if err != nil {
		return nil, err
	}
	args := []string{"-l", targetsFile, "-id", strings.Join(cveIDs, ","), "-jsonl", "-silent", "-no-color"}
	cctx, cancel := context.WithTimeout(ctx, selfscanNucleiTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, nucleiPath, args...)
	return cmd.Output()
}

// selfscanDialer reports whether a TCP connect to host:port succeeds;
// overridable in tests.
var selfscanDialer = func(ctx context.Context, host string, port int) bool {
	d := net.Dialer{Timeout: selfscanDialTimeout}
	cctx, cancel := context.WithTimeout(ctx, selfscanDialTimeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func selfscanEnvInt(env string, def int) int {
	if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func selfscanPorts() []int {
	raw := strings.TrimSpace(os.Getenv(selfscanPortsEnv))
	if raw == "" {
		raw = selfscanDefaultPorts
	}
	var ports []int
	for _, p := range strings.Split(raw, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n < 65536 {
			ports = append(ports, n)
		}
	}
	if len(ports) == 0 {
		ports = []int{80, 443, 8080, 8443}
	}
	return ports
}

// liveHost is an in-scope address with an open port found by the pre-scan.
type liveHost struct {
	ip   netip.Addr
	port int
}

type selfscanSchedState interface {
	GetSchedState(string) (string, error)
	SetSchedState(string, string) error
}

func loadSelfscanCursor(state selfscanSchedState, fingerprint string) selfscanCursor {
	cur := selfscanCursor{Fingerprint: fingerprint, Round: 1, Offset: "0"}
	if state == nil {
		return cur
	}
	raw, err := state.GetSchedState(selfscanCursorStateKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return cur
	}
	var stored selfscanCursor
	if json.Unmarshal([]byte(raw), &stored) != nil {
		return cur
	}
	if stored.Round == 0 {
		stored.Round = 1
	}
	return stored
}

func saveSelfscanCursor(state selfscanSchedState, cur selfscanCursor) error {
	if state == nil {
		return nil
	}
	data, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return state.SetSchedState(selfscanCursorStateKey, string(data))
}

// ingestSelfscanCIDR is the feed-source runner. It is inert (returns 0) unless a
// scope file is configured and the KEV queue is non-empty.
func (s *Server) ingestSelfscanCIDR(ctx context.Context, taskID int64) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	scopePath := selfscanScopePath()
	if scopePath == "" {
		return 0, nil // gate closed: no attested scope
	}
	scope, err := loadSelfscanScope(ctx, scopePath, defaultScopeResolvers())
	if err != nil {
		s.recordFeedsourceFailure(taskID, "selfscan-cidr", err)
		return 0, err
	}
	if !scope.configured() {
		return 0, nil
	}

	// What to hunt: reuse the prioritised KEV queue.
	queueJSON, _ := s.m.pg.GetSchedState("kev:queue")
	if strings.TrimSpace(queueJSON) == "" {
		return 0, nil
	}
	var cves []string
	if err := json.Unmarshal([]byte(queueJSON), &cves); err != nil {
		return 0, nil
	}
	cves = dedupeUpperCVEs(cves)
	if len(cves) == 0 {
		return 0, nil
	}
	if max := selfscanEnvInt(selfscanMaxCVEsEnv, selfscanDefaultMaxCVEs); len(cves) > max {
		cves = cves[:max]
	}

	// Enumerate the next in-scope candidate window, bounded per cycle.
	maxHosts := selfscanEnvInt(selfscanMaxHostsEnv, selfscanDefaultMaxHosts)
	cursor := loadSelfscanCursor(s.m.pg, scope.fingerprint())
	candidates, nextCursor := scope.enumerateIPsCursor(cursor, maxHosts)
	if len(candidates) == 0 {
		return 0, nil
	}

	// Bounded TCP pre-scan for live hosts (defence-in-depth: every probed IP is
	// already in scope because it came from cursor enumeration).
	live := s.selfscanPreScan(ctx, candidates, selfscanPorts())
	if ctx.Err() == nil {
		if err := saveSelfscanCursor(s.m.pg, nextCursor); err != nil {
			s.recordFeedsourceFailure(taskID, "selfscan-cidr", err)
		}
	}
	if len(live) == 0 {
		return 0, nil
	}

	// Confirm with nuclei against the live HTTP surface.
	matches, err := s.selfscanConfirm(ctx, live, cves)
	if err != nil {
		s.recordFeedsourceFailure(taskID, "selfscan-cidr", err)
		// fall through: we may still have partial matches
	}

	// Emit confirmed, in-scope hosts into the feed, tagged with the CVE.
	total := 0
	for host, cve := range matches {
		if !scope.containsHost(host) {
			continue // final scope gate
		}
		ok, err := s.enqueueFeedItem(taskID, feedItem{
			Target:     host,
			Kind:       "ip",
			Class:      feedClassAssetInventory,
			Source:     "selfscan-cidr",
			Provenance: "selfscan:" + cve,
		})
		if err != nil {
			continue
		}
		if ok {
			total++
		}
	}
	return total, nil
}

// selfscanPreScan returns live host:port pairs by TCP-connecting to each
// candidate on each port, with bounded concurrency. Cancellation stops it.
func (s *Server) selfscanPreScan(ctx context.Context, ips []netip.Addr, ports []int) []liveHost {
	conc := selfscanEnvInt(selfscanDialConcEnv, selfscanDefaultDialConc)
	type job struct {
		ip   netip.Addr
		port int
	}
	jobs := make(chan job)
	var (
		mu   sync.Mutex
		live []liveHost
		wg   sync.WaitGroup
	)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				if selfscanDialer(ctx, j.ip.String(), j.port) {
					mu.Lock()
					live = append(live, liveHost{ip: j.ip, port: j.port})
					mu.Unlock()
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			for _, port := range ports {
				if ctx.Err() != nil {
					return
				}
				jobs <- job{ip: ip, port: port}
			}
		}
	}()
	wg.Wait()
	return live
}

// selfscanConfirm runs one nuclei pass over the live HTTP targets restricted to
// the queued CVE template IDs, and maps each matched host back to an in-scope
// IP:port and the CVE that fired.
func (s *Server) selfscanConfirm(ctx context.Context, live []liveHost, cves []string) (map[string]string, error) {
	// Build HTTP(S) target URLs and an index from host -> representative ip:port.
	var urls []string
	ipPortByHost := make(map[string]string)
	for _, h := range live {
		scheme := "http"
		if h.port == 443 || h.port == 8443 {
			scheme = "https"
		}
		u := fmt.Sprintf("%s://%s:%d", scheme, h.ip.String(), h.port)
		urls = append(urls, u)
		ipPortByHost[h.ip.String()] = net.JoinHostPort(h.ip.String(), strconv.Itoa(h.port))
		ipPortByHost[fmt.Sprintf("%s:%d", h.ip.String(), h.port)] = net.JoinHostPort(h.ip.String(), strconv.Itoa(h.port))
	}
	if len(urls) == 0 {
		return nil, nil
	}
	sort.Strings(urls)

	tmp, err := os.CreateTemp("", "selfscan-targets-*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	for _, u := range urls {
		fmt.Fprintln(tmp, u)
	}
	tmp.Close()

	out, runErr := selfscanNucleiRunner(ctx, tmp.Name(), cves)
	matches := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var f struct {
			TemplateID string `json:"template-id"`
			Host       string `json:"host"`
			IP         string `json:"ip"`
			Matched    string `json:"matched-at"`
		}
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(f.TemplateID))
		ip := selfscanExtractIP(f.IP, f.Host, f.Matched)
		if ip == "" || cve == "" {
			continue
		}
		hostPort := ip
		if hp, ok := ipPortByHost[ip]; ok {
			hostPort = hp
		}
		matches[hostPort] = cve
	}
	return matches, runErr
}

// selfscanExtractIP pulls a bare IP out of nuclei's ip/host/matched-at fields.
func selfscanExtractIP(ipField, hostField, matched string) string {
	if ip := strings.TrimSpace(ipField); net.ParseIP(ip) != nil {
		return ip
	}
	for _, cand := range []string{hostField, matched} {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		// Strip scheme and path.
		if i := strings.Index(cand, "://"); i >= 0 {
			cand = cand[i+3:]
		}
		if i := strings.IndexAny(cand, "/"); i >= 0 {
			cand = cand[:i]
		}
		host := cand
		if h, _, err := net.SplitHostPort(cand); err == nil {
			host = h
		}
		if net.ParseIP(host) != nil {
			return host
		}
	}
	return ""
}

func dedupeUpperCVEs(in []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

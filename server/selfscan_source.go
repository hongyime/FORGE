package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
// enqueueFeedItem for "where results go". It runs on its own loop
// (selfscanLoop), building the KEV queue on demand when empty, so it does
// not depend on runner ordering in the daily feed-sources pass. It is inert
// unless a scope file is configured, and every emitted host is re-checked
// against scope.

const (
	selfscanMaxHostsEnv  = "FORGE_SELFSCAN_MAX_HOSTS" // cap IPs pre-scanned per cycle
	selfscanMaxCVEsEnv   = "FORGE_SELFSCAN_MAX_CVES"  // cap CVEs confirmed per cycle
	selfscanPortsEnv     = "FORGE_SELFSCAN_PORTS"     // TCP ports to pre-scan
	selfscanDialConcEnv  = "FORGE_SELFSCAN_DIAL_CONC" // concurrent dials
	selfscanProbeModeEnv = "FORGE_SELFSCAN_PROBE_MODE"
	selfscanUDPPortsEnv  = "FORGE_SELFSCAN_UDP_PORTS"

	selfscanProbeModeTCP = "tcp"
	selfscanProbeModeSYN = "syn"

	selfscanDefaultMaxHosts = 4096
	selfscanDefaultMaxCVEs  = 200
	selfscanDefaultPorts    = "80,443,8080,8443"
	selfscanDefaultDialConc = 100
	selfscanDialTimeout     = 2 * time.Second
	// Confirm budget must cover the whole live window (thousands of hosts x
	// ~200 templates takes tens of minutes); 10m truncated coverage to the
	// lexicographically-first hosts and silently matched nothing.
	selfscanNucleiTimeout = 55 * time.Minute
	selfscanSYNTimeout      = 10 * time.Minute
)

// selfscanNucleiRunner runs nuclei and returns raw JSONL output; overridable in
// tests so the source can be exercised without the binary or the network.
var selfscanNucleiRunner = func(ctx context.Context, targetsFile string, cveIDs []string) ([]byte, error) {
	nucleiPath, err := exec.LookPath("nuclei")
	if err != nil {
		return nil, err
	}
	args := []string{"-l", targetsFile, "-id", strings.Join(cveIDs, ","), "-jsonl", "-silent", "-no-color", "-duc"}
	if dir := nucleiTemplatesDir(); dir != "" {
		if _, err := os.Stat(dir); err == nil {
			args = append(args, "-t", dir)
		}
	}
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

// selfscanSYNScan runs an opt-in SYN-mode scan; overridable in tests. The
// default implementation shells out to nmap and falls back to TCP connect in
// selfscanPreScan when nmap or raw-socket privileges are unavailable.
var selfscanSYNScan = func(ctx context.Context, ips []netip.Addr, ports []int) ([]liveHost, error) {
	return runSelfscanSYNScan(ctx, ips, ports)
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

func selfscanProbeMode() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv(selfscanProbeModeEnv)), selfscanProbeModeSYN) {
		return selfscanProbeModeSYN
	}
	return selfscanProbeModeTCP
}

func selfscanUDPPorts() []int {
	raw := strings.TrimSpace(os.Getenv(selfscanUDPPortsEnv))
	if raw == "" {
		return nil
	}
	seen := make(map[int]struct{})
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		ports = append(ports, n)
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

	// What to hunt: reuse the prioritised KEV queue. The sweep is decoupled
	// from the daily pass, so build the queue on demand when it is empty
	// instead of no-opping until some later pass happens to populate it.
	queueJSON, _ := s.m.pg.GetSchedState("kev:queue")
	if strings.TrimSpace(queueJSON) == "" {
		_, _ = s.ingestFeedsource(ctx, taskID, "kev", feedSourceURL(feedSourceKEVURLEnv, feedSourceKEVURLDefault), nil)
		_, _ = s.ingestFeedsource(ctx, taskID, "epss", feedSourceURL(feedSourceEPSSURLEnv, feedSourceEPSSURLDefault), nil)
		_, _ = s.ingestKEVPrioritize(ctx, taskID)
		queueJSON, _ = s.m.pg.GetSchedState("kev:queue")
	}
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
	// Filter to CVEs that actually have a nuclei template BEFORE applying the
	// cap: truncating the raw queue first spent the whole budget on CVEs
	// nuclei cannot run (browser/Apple KEV entries with no template), which
	// structurally guaranteed 0 emitted. Empty template set (no templates
	// dir installed) keeps the unfiltered list.
	if templated := selfscanTemplatedCVEs(nucleiTemplatesDir()); len(templated) > 0 {
		filtered := cves[:0]
		for _, cve := range cves {
			if templated[cve] {
				filtered = append(filtered, cve)
			}
		}
		cves = filtered
		if len(cves) == 0 {
			log.Printf("[selfscan] cycle: no template-backed CVEs in KEV queue")
			return 0, nil
		}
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
	udpLive := s.selfscanUDPProbe(ctx, candidates, selfscanUDPPorts())
	if ctx.Err() == nil {
		if err := saveSelfscanCursor(s.m.pg, nextCursor); err != nil {
			s.recordFeedsourceFailure(taskID, "selfscan-cidr", err)
		}
	}
	if len(live) == 0 && len(udpLive) == 0 {
		log.Printf("[selfscan] cycle candidates=%d live=0 templated_cves=%d emitted=0", len(candidates), len(cves))
		return 0, nil
	}

	// Confirm with nuclei against the live HTTP surface.
	matches, err := s.selfscanConfirm(ctx, live, cves)
	if err != nil {
		s.recordFeedsourceFailure(taskID, "selfscan-cidr", err)
		log.Printf("[selfscan] confirm error (partial matches kept): %s", boundRecipeText(err.Error(), 200))
		// fall through: we may still have partial matches
	}

	// Emit confirmed, in-scope hosts into the feed, tagged with the CVE.
	total := 0
	emitted := make(map[string]struct{})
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
			emitted[host] = struct{}{}
			total++
		}
	}
	for _, h := range udpLive {
		host := net.JoinHostPort(h.ip.String(), strconv.Itoa(h.port))
		if _, dup := emitted[host]; dup {
			continue
		}
		if !scope.containsHost(host) {
			continue
		}
		ok, err := s.enqueueFeedItem(taskID, feedItem{
			Target:     host,
			Kind:       "ip",
			Class:      feedClassAssetInventory,
			Source:     "selfscan-cidr",
			Provenance: fmt.Sprintf("selfscan-udp:%d", h.port),
		})
		if err != nil {
			continue
		}
		if ok {
			emitted[host] = struct{}{}
			total++
		}
	}
	log.Printf("[selfscan] cycle candidates=%d live=%d templated_cves=%d matches=%d emitted=%d",
		len(candidates), len(live), len(cves), len(matches), total)
	return total, nil
}

// selfscanTemplatedCVEs returns the uppercase CVE IDs that have a template
// file in dir (any category cves tree).
func selfscanTemplatedCVEs(dir string) map[string]bool {
	out := make(map[string]bool)
	if dir == "" {
		return out
	}
	for _, sub := range []string{"http/cves", "network/cves", "code/cves", "javascript/cves", "dast/cves", "headless/cves", "cves"} {
		root := filepath.Join(dir, filepath.FromSlash(sub))
		_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			name := strings.ToUpper(d.Name())
			if strings.HasPrefix(name, "CVE-") {
				out[strings.TrimSuffix(strings.TrimSuffix(name, ".YAML"), ".YML")] = true
			}
			return nil
		})
	}
	return out
}

// selfscanPreScan returns live host:port pairs for each candidate. Default
// mode is TCP connect; SYN mode is opt-in and falls back to TCP connect on
// nmap/raw-socket failure. Cancellation stops it.
func (s *Server) selfscanPreScan(ctx context.Context, ips []netip.Addr, ports []int) []liveHost {
	if selfscanProbeMode() == selfscanProbeModeSYN {
		if live, err := selfscanSYNScan(ctx, ips, ports); err == nil {
			return live
		}
	}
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

func runSelfscanSYNScan(ctx context.Context, ips []netip.Addr, ports []int) ([]liveHost, error) {
	if len(ips) == 0 || len(ports) == 0 {
		return nil, nil
	}
	nmapPath, err := exec.LookPath("nmap")
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp("", "selfscan-syn-targets-*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	for _, ip := range ips {
		if _, err := fmt.Fprintln(tmp, ip.String()); err != nil {
			tmp.Close()
			return nil, err
		}
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	portParts := make([]string, 0, len(ports))
	for _, port := range ports {
		portParts = append(portParts, strconv.Itoa(port))
	}
	cctx, cancel := context.WithTimeout(ctx, selfscanSYNTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, nmapPath, "-sS", "-Pn", "-T4", "-p", strings.Join(portParts, ","), "--open", "-oG", "-", "-iL", tmp.Name())
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseSelfscanSYNOutput(out), nil
}

func parseSelfscanSYNOutput(out []byte) []liveHost {
	var live []liveHost
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "Host:" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		portsIdx := -1
		for i, f := range fields {
			if f == "Ports:" {
				portsIdx = i
				break
			}
		}
		if portsIdx < 0 {
			continue
		}
		rest := strings.Join(fields[portsIdx+1:], " ")
		for _, entry := range strings.Split(rest, ",") {
			parts := strings.Split(strings.TrimSpace(entry), "/")
			if len(parts) < 2 || parts[1] != "open" {
				continue
			}
			port, err := strconv.Atoi(parts[0])
			if err != nil {
				continue
			}
			live = append(live, liveHost{ip: ip, port: port})
		}
	}
	return live
}

func selfscanUDPPayload(port int) []byte {
	switch port {
	case 53:
		return []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	case 123:
		payload := make([]byte, 48)
		payload[0] = 0x23
		return payload
	default:
		return []byte{}
	}
}

func (s *Server) selfscanUDPProbe(ctx context.Context, ips []netip.Addr, ports []int) []liveHost {
	if len(ips) == 0 || len(ports) == 0 {
		return nil
	}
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
	dialer := net.Dialer{Timeout: selfscanDialTimeout}
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(j.ip.String(), strconv.Itoa(j.port)))
				if err != nil {
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(selfscanDialTimeout))
				if _, err := conn.Write(selfscanUDPPayload(j.port)); err == nil {
					buf := make([]byte, 512)
					if n, err := conn.Read(buf); err == nil && n > 0 {
						mu.Lock()
						live = append(live, liveHost{ip: j.ip, port: j.port})
						mu.Unlock()
					}
				}
				_ = conn.Close()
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

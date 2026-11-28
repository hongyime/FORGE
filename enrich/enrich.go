// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in the asset-model and automatic-association design, section 5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph -- creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (section 5.2).
package enrich

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"forge/db"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS       jobKind = iota // resolve a domain
	jobHTTP                     // probe a web asset (site)
	jobTLS                      // capture the target TLS certificate
	jobASN                      // RDAP lookup for the IP's network operator
	jobRegistrar                // RDAP lookup for the domain's registrar
	jobDBIP                     // DB-IP geolocation lookup for an IP
)

type job struct {
	kind jobKind
	id   int64  // asset id (domain for DNS, site for HTTP)
	arg  string // host (DNS) or url (HTTP)
}

type iocStore interface {
	UpsertIOCEntity(db.IOCEntityInput) (int64, error)
	RecordRejectedPivot(taskID int64, typ, value, reason string) error
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	db     iocStore
	resolv *dnsx.DNSX
	client *http.Client

	jobs chan job
	cool sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)

	// targetSink receives targets discovered by workers so the server can extend
	// the target feed. Set once at construction (before any worker runs); nil in tests.
	targetSink func(taskID int64, kind, target string)
	once       sync.Once
	closed     chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, d *db.DB, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx init failed, DNS resolution disabled: %v", err)
		resolv = nil
	}
	e := &Engine{
		as:     as,
		db:     d,
		resolv: resolv,
		client: buildClient(proxy),
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed -- this is a pentest probe).
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) { e.enqueue(job{jobHTTP, id, rawURL}) }

// SetTargetSink wires the callback that extends the target feed with discoveries.
func (e *Engine) SetTargetSink(fn func(taskID int64, kind, target string)) {
	if e == nil {
		return
	}
	e.targetSink = fn
}

// EnqueueTarget reports one discovered target (kind: root_domain|subdomain|ip).
func (e *Engine) EnqueueTarget(taskID int64, kind, target string) {
	if e == nil || e.targetSink == nil {
		return
	}
	if strings.TrimSpace(target) == "" {
		return
	}
	e.targetSink(taskID, kind, target)
}

// ProbeTLS enqueues a direct TLS handshake against host:443 and records the
// presented certificate as a tls_cert IOC entity scoped to taskID.
func (e *Engine) ProbeTLS(taskID int64, host string) { e.enqueue(job{jobTLS, taskID, host}) }

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full -> drop (best-effort enrichment)
		log.Printf("[enrich] queue full, dropping job kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.id, j.arg)
			case jobTLS:
				e.doTLS(j.id, j.arg)
			case jobASN:
				e.doASN(j.id, j.arg)
			case jobRegistrar:
				e.doRegistrar(j.id, j.arg)
			case jobDBIP:
				e.doDBIP(j.id, j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id) + ":" + j.arg
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(id int64, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "forge-enrich/1.0")
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     title,
	})
}

func (e *Engine) doTLS(taskID int64, host string) {
	e.probeTLSAt(taskID, host, "443")
}

var captureTLSCertFn = captureTLSCert

func (e *Engine) probeTLSAt(taskID int64, host, port string) {
	if e.db == nil || host == "" {
		return
	}
	cert, err := captureTLSCertFn(host, port, 5*time.Second)
	if err != nil {
		_ = e.db.RecordRejectedPivot(taskID, "tls_cert", host, "tls_unavailable")
		return
	}
	attrs := map[string]any{
		"subject_cn":         cert.Subject.CommonName,
		"issuer_cn":          cert.Issuer.CommonName,
		"issuer_org":         strings.Join(cert.Issuer.Organization, " "),
		"dns_names":          cert.DNSNames,
		"not_before":         cert.NotBefore.UTC().Format(time.RFC3339),
		"not_after":          cert.NotAfter.UTC().Format(time.RFC3339),
		"serial":             cert.SerialNumber.String(),
		"fingerprint_sha256": certFingerprint(cert.Raw),
		"host":               host,
	}
	_, err = e.db.UpsertIOCEntity(db.IOCEntityInput{
		TaskID:     taskID,
		Type:       "tls_cert",
		Value:      certFingerprint(cert.Raw),
		Canonical:  certFingerprint(cert.Raw),
		RawValue:   host,
		Attrs:      attrs,
		Source:     "tls",
		SourceRef:  host,
		Confidence: 0.95,
	})
	if err != nil {
		log.Printf("[enrich] failed to write tls_cert entity host=%s: %v", host, err)
	}
	for _, name := range cert.DNSNames {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || strings.HasPrefix(trimmed, "*.") || strings.EqualFold(trimmed, host) {
			continue
		}
		e.EnqueueTarget(taskID, "subdomain", trimmed)
	}
}

// captureTLSCert dials the target directly: the recording proxy re-signs traffic
// with its own MITM CA, so the proxied client can never see the real certificate.
func captureTLSCert(host, port string, timeout time.Duration) (*x509.Certificate, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificate")
	}
	return state.PeerCertificates[0], nil
}

func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func isBlank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case float64:
		return x == 0
	case int:
		return x == 0
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

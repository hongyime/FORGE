package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"forge/db"
)

// fakePTRResolver is a deterministic in-memory ptrResolver. Map keys are the
// exact IP for LookupAddr and the normalized (lowercase, no trailing dot) host
// for LookupIPAddr, matching what the correlator sends.
type fakePTRResolver struct {
	addr    map[string][]string
	addrErr map[string]error
	ips     map[string][]string
	ipErr   map[string]error
	block   bool
}

func (f *fakePTRResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := f.addrErr[addr]; err != nil {
		return nil, err
	}
	return f.addr[addr], nil
}

func (f *fakePTRResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	key := db.DomainKey(host)
	if err := f.ipErr[key]; err != nil {
		return nil, err
	}
	addrs := make([]net.IPAddr, 0, len(f.ips[key]))
	for _, raw := range f.ips[key] {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		addrs = append(addrs, net.IPAddr{IP: ip})
	}
	return addrs, nil
}

func dnsNotFound(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func ptrOf(res ptrResolver) *ptrCorrelator {
	return &ptrCorrelator{res: res, timeout: time.Second}
}

func findPair(t *testing.T, out ptrCorrelation, domain string) ptrPair {
	t.Helper()
	for _, p := range out.Pairs {
		if p.Domain == domain {
			return p
		}
	}
	t.Fatalf("no pair for %q in %+v", domain, out.Pairs)
	return ptrPair{}
}

func TestPTRCorrelateConfirmsForwardPair(t *testing.T) {
	res := &fakePTRResolver{
		addr: map[string][]string{"192.0.2.10": {"mail.example.test."}},
		ips:  map[string][]string{"mail.example.test": {"192.0.2.10"}},
	}
	out, err := ptrOf(res).correlate(context.Background(), "192.0.2.10", "")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	if out.Graph != "skipped" {
		t.Fatalf("graph = %q, want skipped without an asset store", out.Graph)
	}
	if len(out.PTRNames) != 1 || out.PTRNames[0] != "mail.example.test" {
		t.Fatalf("ptr_names = %v, want [mail.example.test] (trailing dot removed)", out.PTRNames)
	}
	p := findPair(t, out, "mail.example.test")
	if !p.Confirmed || p.Source != "ptr" {
		t.Fatalf("pair = %+v, want confirmed ptr pair", p)
	}
	if len(p.IPs) != 1 || p.IPs[0] != "192.0.2.10" {
		t.Fatalf("pair ips = %v, want [192.0.2.10]", p.IPs)
	}
}

func TestPTRCorrelateWithoutPTRRecord(t *testing.T) {
	cases := []struct {
		name string
		res  *fakePTRResolver
	}{
		{name: "nxdomain", res: &fakePTRResolver{addrErr: map[string]error{"192.0.2.11": dnsNotFound("11.2.0.192.in-addr.arpa")}}},
		{name: "empty answer", res: &fakePTRResolver{addr: map[string][]string{"192.0.2.11": nil}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := ptrOf(tc.res).correlate(context.Background(), "192.0.2.11", "")
			if err != nil {
				t.Fatalf("correlate: %v (a missing PTR is not a failure)", err)
			}
			if len(out.Pairs) != 0 {
				t.Fatalf("pairs = %+v, want none", out.Pairs)
			}
			if out.Note != "no PTR record" {
				t.Fatalf("note = %q, want no PTR record", out.Note)
			}
		})
	}
}

func TestPTRCorrelateMismatchIsCorrelationOnly(t *testing.T) {
	res := &fakePTRResolver{
		addr: map[string][]string{"192.0.2.12": {"stale.example.test."}},
		ips:  map[string][]string{"stale.example.test": {"198.51.100.9"}},
	}
	out, err := ptrOf(res).correlate(context.Background(), "192.0.2.12", "")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	p := findPair(t, out, "stale.example.test")
	if p.Confirmed {
		t.Fatalf("pair = %+v, want unconfirmed: the name does not resolve back to the IP", p)
	}
	if len(p.IPs) != 1 || p.IPs[0] != "198.51.100.9" {
		t.Fatalf("pair ips = %v, want the observed forward answer", p.IPs)
	}
}

func TestPTRCorrelateForwardNameDoesNotResolve(t *testing.T) {
	res := &fakePTRResolver{
		addr:  map[string][]string{"192.0.2.13": {"gone.example.test."}},
		ipErr: map[string]error{"gone.example.test": dnsNotFound("gone.example.test")},
	}
	out, err := ptrOf(res).correlate(context.Background(), "192.0.2.13", "")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	p := findPair(t, out, "gone.example.test")
	if p.Confirmed || len(p.IPs) != 0 {
		t.Fatalf("pair = %+v, want an unconfirmed correlation with no addresses", p)
	}
}

func TestPTRCorrelateIPv6(t *testing.T) {
	res := &fakePTRResolver{
		addr: map[string][]string{"2001:db8::5": {"v6.example.test."}},
		ips:  map[string][]string{"v6.example.test": {"2001:db8::5"}},
	}
	out, err := ptrOf(res).correlate(context.Background(), "2001:db8::5", "")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	p := findPair(t, out, "v6.example.test")
	if !p.Confirmed {
		t.Fatalf("pair = %+v, want confirmed IPv6 pair", p)
	}
	if !strings.Contains(strings.Join(p.IPs, ","), "2001:db8::5") {
		t.Fatalf("pair ips = %v, want the IPv6 address", p.IPs)
	}
}

func TestPTRCorrelateForwardDomain(t *testing.T) {
	res := &fakePTRResolver{
		ips: map[string][]string{"www.example.test": {"192.0.2.20", "2001:db8::20"}},
	}
	out, err := ptrOf(res).correlate(context.Background(), "", "WWW.Example.Test.")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	if out.Kind != "domain" || out.Input != "www.example.test" {
		t.Fatalf("kind/input = %q/%q, want domain/www.example.test", out.Kind, out.Input)
	}
	p := findPair(t, out, "www.example.test")
	if !p.Confirmed || p.Source != "forward" {
		t.Fatalf("pair = %+v, want a confirmed forward pair", p)
	}
	if len(p.IPs) != 2 {
		t.Fatalf("pair ips = %v, want both A and AAAA answers", p.IPs)
	}
}

func TestPTRCorrelateNoForwardRecord(t *testing.T) {
	res := &fakePTRResolver{ipErr: map[string]error{"empty.example.test": dnsNotFound("empty.example.test")}}
	out, err := ptrOf(res).correlate(context.Background(), "", "empty.example.test")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	p := findPair(t, out, "empty.example.test")
	if p.Confirmed || len(p.IPs) != 0 {
		t.Fatalf("pair = %+v, want unconfirmed with no addresses", p)
	}
	if out.Note != "domain does not resolve" {
		t.Fatalf("note = %q, want domain does not resolve", out.Note)
	}
}

func TestPTRCorrelateContextTimeout(t *testing.T) {
	c := &ptrCorrelator{res: &fakePTRResolver{block: true}, timeout: 25 * time.Millisecond}
	start := time.Now()
	_, err := c.correlate(context.Background(), "192.0.2.14", "")
	if err == nil {
		t.Fatal("correlate returned nil error on a blocked resolver")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took %v, want the configured bound", elapsed)
	}
}

func TestPTRCorrelateRejectsInvalidInput(t *testing.T) {
	c := ptrOf(&fakePTRResolver{})
	for _, tc := range []struct{ ip, domain string }{
		{},
		{ip: "not-an-ip"},
		{domain: "bad host name"},
		{domain: "192.0.2.15"},
	} {
		if _, err := c.correlate(context.Background(), tc.ip, tc.domain); err == nil {
			t.Fatalf("correlate(%q,%q) = nil error, want rejection", tc.ip, tc.domain)
		}
	}
}

func TestPTRCorrelateCapsNamesPerIP(t *testing.T) {
	ips := map[string][]string{}
	names := make([]string, 0, ptrMaxNames+4)
	for i := 0; i < ptrMaxNames+4; i++ {
		name := fmt.Sprintf("n%d.example.test", i)
		names = append(names, name)
		ips[name] = []string{"192.0.2.30"}
	}
	res := &fakePTRResolver{addr: map[string][]string{"192.0.2.30": names}, ips: ips}
	out, err := ptrOf(res).correlate(context.Background(), "192.0.2.30", "")
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	if len(out.PTRNames) != ptrMaxNames || len(out.Pairs) != ptrMaxNames {
		t.Fatalf("names/pairs = %d/%d, want the cap %d", len(out.PTRNames), len(out.Pairs), ptrMaxNames)
	}
}

// TestPTRCorrelateWritesAssetGraph proves the confirmed pair reaches the real
// asset graph through the shared upsert path and that a second run adds no
// duplicate assets.
func TestPTRCorrelateWritesAssetGraph(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()

	domain := "ptr-corr-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".example.test"
	ip := "192.0.2.77"
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1 OR ip=$2`, domain, ip)
	})
	root, _ := db.RootDomain(domain)

	res := &fakePTRResolver{
		addr: map[string][]string{ip: {domain + "."}},
		ips:  map[string][]string{domain: {ip}},
	}
	tool := (&Server{m: &Manager{pg: pg}}).ptrCorrelateToolWith(res)
	call := func() ptrCorrelation {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"ip": ip})
		result, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		if result.IsError {
			t.Fatalf("tool call error result: %s", result.Flatten())
		}
		var out ptrCorrelation
		if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
			t.Fatalf("decode tool result %q: %v", result.Flatten(), err)
		}
		return out
	}

	first := call()
	if first.Graph != "recorded" {
		t.Fatalf("graph = %q, want recorded", first.Graph)
	}
	second := call()
	if second.Graph != "recorded" {
		t.Fatalf("second run graph = %q, want recorded (idempotent)", second.Graph)
	}

	var subdomains, ips, roots int
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain=$1`, domain).Scan(&subdomains); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='ip' AND ip=$1`, ip).Scan(&ips); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='root_domain' AND domain=$1`, root).Scan(&roots); err != nil {
		t.Fatal(err)
	}
	if subdomains != 1 || ips != 1 || roots != 1 {
		t.Fatalf("rows subdomain/ip/root = %d/%d/%d, want 1/1/1 after two runs", subdomains, ips, roots)
	}

	var bound, records string
	if err := pg.QueryRow(`SELECT COALESCE(array_to_json(bound_domains)::text,'[]'), COALESCE(array_to_json(record_value)::text,'[]')
FROM assets WHERE type='ip' AND ip=$1`, ip).Scan(&bound, &records); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bound, domain) {
		t.Fatalf("ip bound_domains = %s, want %s", bound, domain)
	}
	var subRecords string
	if err := pg.QueryRow(`SELECT COALESCE(array_to_json(record_value)::text,'[]') FROM assets WHERE type='subdomain' AND domain=$1 AND record_type='A'`, domain).Scan(&subRecords); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subRecords, ip) {
		t.Fatalf("subdomain record_value = %s, want %s", subRecords, ip)
	}
}

func TestPTRCorrelatorSink(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()

	domain := "ptr-sink-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".example.test"
	ip := "192.0.2.88"
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1 OR ip=$2`, domain, ip)
	})

	var enqueued []string
	c := &ptrCorrelator{
		assets: pg.Assets(),
		sink: func(d string) {
			enqueued = append(enqueued, d)
		},
	}

	pairs := []ptrPair{
		{Domain: domain, IPs: []string{ip}, Confirmed: true},
		{Domain: "unconfirmed.example.test", IPs: []string{"192.0.2.89"}, Confirmed: false},
	}
	wrote, err := c.record(pairs)
	if err != nil {
		t.Fatal(err)
	}
	if wrote != 1 {
		t.Fatalf("wrote = %d, want 1", wrote)
	}
	if len(enqueued) != 1 || enqueued[0] != domain {
		t.Fatalf("enqueued = %v, want [%s]", enqueued, domain)
	}

	// nil sink changes nothing
	cNil := &ptrCorrelator{assets: pg.Assets(), sink: nil}
	domain2 := "ptr-nil-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".example.test"
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain2)
	})
	wroteNil, err := cNil.record([]ptrPair{{Domain: domain2, IPs: []string{ip}, Confirmed: true}})
	if err != nil {
		t.Fatal(err)
	}
	if wroteNil != 1 {
		t.Fatalf("wroteNil = %d, want 1", wroteNil)
	}
}

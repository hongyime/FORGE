package server

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"forge/db"
	"forge/server/ptr"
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
	call := func() ptr.Correlation {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"ip": ip})
		result, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("tool call: %v", err)
		}
		if result.IsError {
			t.Fatalf("tool call error result: %s", result.Flatten())
		}
		var out ptr.Correlation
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

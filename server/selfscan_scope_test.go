package server

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testResolvers() scopeResolvers {
	return scopeResolvers{
		resolveIPs: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "app.example.com":
				return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
			case "api.corp.test":
				return []netip.Addr{netip.MustParseAddr("192.0.2.80")}, nil
			case "www.corp.test":
				return []netip.Addr{netip.MustParseAddr("192.0.2.81")}, nil
			case "corp.test":
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
			default:
				return nil, nil
			}
		},
		expandASN: func(_ context.Context, asn string) ([]netip.Prefix, error) {
			if asn == "AS64496" {
				return []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, nil
			}
			return nil, nil
		},
		expandCTLogs: func(_ context.Context, domain string) ([]string, error) {
			if domain == "corp.test" {
				return []string{"api.corp.test", "www.corp.test", "out.of.scope.example"}, nil
			}
			return nil, nil
		},
	}
}

func writeScope(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadSelfscanScope_Empty(t *testing.T) {
	sc, err := loadSelfscanScope(context.Background(), "", testResolvers())
	if err != nil {
		t.Fatal(err)
	}
	if sc.configured() {
		t.Fatal("empty scope must be inert")
	}
	// Missing file is also inert, not an error.
	sc, err = loadSelfscanScope(context.Background(), "/no/such/scope/file.txt", testResolvers())
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if sc.configured() {
		t.Fatal("missing file must be inert")
	}
}

func TestLoadSelfscanScope_AllForms(t *testing.T) {
	body := `# attested scope
192.0.2.0/24
198.51.100.200          # a bare IP with a trailing comment
AS64496
app.example.com
not-a-real-host.invalid
`
	sc, err := loadSelfscanScope(context.Background(), writeScope(t, body), testResolvers())
	if err != nil {
		t.Fatal(err)
	}
	if !sc.configured() {
		t.Fatal("scope should be configured")
	}
	cases := map[string]bool{
		"192.0.2.55":     true,  // CIDR
		"198.51.100.200": true,  // bare IP
		"203.0.113.9":    true,  // ASN-expanded
		"198.51.100.7":   true,  // resolved domain
		"192.0.3.1":      false, // outside
		"8.8.8.8":        false, // outside
	}
	for ip, want := range cases {
		if got := sc.contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("contains(%s)=%v want %v", ip, got, want)
		}
	}
}

func TestLoadSelfscanScope_WildcardCTExpansion(t *testing.T) {
	sc, err := loadSelfscanScope(context.Background(), writeScope(t, "*.corp.test\n"), testResolvers())
	if err != nil {
		t.Fatal(err)
	}
	// Base domain + CT-discovered subdomains that resolve are in scope.
	for _, ip := range []string{"192.0.2.1", "192.0.2.80", "192.0.2.81"} {
		if !sc.contains(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be in scope via wildcard CT expansion", ip)
		}
	}
	// A CT result outside the wildcard's domain still only contributes if it
	// resolves; out.of.scope.example has no resolver entry, so nothing leaks.
	if sc.contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("unexpected out-of-scope address")
	}
}

func TestSelfscanScope_ContainsHost(t *testing.T) {
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, "192.0.2.0/24\n"), testResolvers())
	if !sc.containsHost("192.0.2.10:443") {
		t.Error("host:port in scope should match")
	}
	if !sc.containsHost("192.0.2.10") {
		t.Error("bare host in scope should match")
	}
	if sc.containsHost("10.0.0.1:80") {
		t.Error("out-of-scope host must not match")
	}
	if sc.containsHost("example.com:80") {
		t.Error("non-IP host must be out of scope")
	}
}

func TestSelfscanScope_EnumerateCapAndSkipHugeV6(t *testing.T) {
	body := "192.0.2.0/24\n2001:db8::/32\n203.0.113.5\n"
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, body), testResolvers())
	ips := sc.enumerateIPs(10)
	if len(ips) != 10 {
		t.Fatalf("expected cap of 10, got %d", len(ips))
	}
	// The huge /32 IPv6 prefix must not have been walked; every result is in scope.
	for _, ip := range ips {
		if !sc.contains(ip) {
			t.Errorf("enumerated %s not in scope", ip)
		}
		if ip.Is6() && !ip.Is4In6() {
			t.Errorf("huge IPv6 prefix should have been skipped, got %s", ip)
		}
	}
}

func TestSelfscanScope_EnumerateHostRoutesOnly(t *testing.T) {
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, "203.0.113.5\n203.0.113.6\n"), testResolvers())
	ips := sc.enumerateIPs(100)
	if len(ips) != 2 {
		t.Fatalf("expected 2 host routes, got %d", len(ips))
	}
}

func TestIsASNToken(t *testing.T) {
	for _, s := range []string{"AS1", "AS64496", "as13335"} {
		if !isASNToken(s) {
			t.Errorf("%s should be an ASN token", s)
		}
	}
	for _, s := range []string{"A1", "AS", "ASN12", "example.com", "1.2.3.4"} {
		if isASNToken(s) {
			t.Errorf("%s should not be an ASN token", s)
		}
	}
}

func selfscanAddrStrings(ips []netip.Addr) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func TestLoadSelfscanScope_ParallelASNExpansionPreservesOrder(t *testing.T) {
	t.Setenv(selfscanASNConcEnv, "2")
	var mu sync.Mutex
	calls := map[string]int{}
	res := scopeResolvers{
		expandASN: func(_ context.Context, asn string) ([]netip.Prefix, error) {
			mu.Lock()
			calls[asn]++
			mu.Unlock()
			switch asn {
			case "AS1":
				time.Sleep(20 * time.Millisecond)
				return []netip.Prefix{netip.MustParsePrefix("203.0.113.0/30")}, nil
			case "AS2":
				return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/30")}, nil
			default:
				return nil, nil
			}
		},
	}
	sc, err := loadSelfscanScope(context.Background(), writeScope(t, "AS1\n192.0.2.0/30\nAS2\nAS1\n"), res)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(sc.prefixes))
	for _, p := range sc.prefixes {
		got = append(got, p.String())
	}
	want := []string{"203.0.113.0/30", "192.0.2.0/30", "198.51.100.0/30"}
	if len(got) != len(want) {
		t.Fatalf("prefix order=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("prefix order=%v want %v", got, want)
		}
	}
	if calls["AS1"] != 1 || calls["AS2"] != 1 {
		t.Fatalf("ASN call counts=%v want AS1/AS2 once each", calls)
	}
}

func TestSelfscanASNCachePersistsSuccessOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asn-cache.json")
	now := time.Now().UTC().Truncate(time.Second)
	c := newSelfscanASNCache(path)
	c.putSuccess("AS64496", []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, now)
	c.putNegative("AS1", now)
	if _, ok := c.get("AS1", now); !ok {
		t.Fatal("negative entry should hit in memory")
	}
	c.flush()

	c2 := newSelfscanASNCache(path)
	got, ok := c2.get("AS64496", now.Add(time.Hour))
	if !ok || len(got) != 1 || got[0].String() != "203.0.113.0/24" {
		t.Fatalf("persisted success=%v ok=%v", got, ok)
	}
	if _, ok := c2.get("AS1", now); ok {
		t.Fatal("negative entry must not persist")
	}
	if _, ok := c2.get("AS64496", now.Add(selfscanASNCacheTTL+time.Second)); ok {
		t.Fatal("expired success entry must miss")
	}
}

func TestSelfscanScopeCursorAdvancesAndWraps(t *testing.T) {
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, "192.0.2.0/30\n198.51.100.0/30\n"), testResolvers())
	cur := selfscanCursor{Fingerprint: sc.fingerprint(), Round: 1, Offset: "0"}

	ips, cur := sc.enumerateIPsCursor(cur, 3)
	if got, want := selfscanAddrStrings(ips), []string{"192.0.2.0", "192.0.2.1", "192.0.2.2"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("first window=%v want %v", got, want)
	}
	if cur.PrefixIndex != 0 || cur.Offset != "3" || cur.Round != 1 {
		t.Fatalf("cursor after first=%+v", cur)
	}

	ips, cur = sc.enumerateIPsCursor(cur, 3)
	if got, want := selfscanAddrStrings(ips), []string{"192.0.2.3", "198.51.100.0", "198.51.100.1"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("second window=%v want %v", got, want)
	}
	if cur.PrefixIndex != 1 || cur.Offset != "2" || cur.Round != 1 {
		t.Fatalf("cursor after second=%+v", cur)
	}

	ips, cur = sc.enumerateIPsCursor(cur, 3)
	if got, want := selfscanAddrStrings(ips), []string{"198.51.100.2", "198.51.100.3"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("tail window=%v want %v", got, want)
	}
	if cur.Round != 2 || cur.PrefixIndex != 0 || cur.Offset != "0" {
		t.Fatalf("wrapped cursor=%+v", cur)
	}
}

func TestSelfscanScopeCursorResetsOnFingerprintChange(t *testing.T) {
	scA, _ := loadSelfscanScope(context.Background(), writeScope(t, "192.0.2.0/30\n"), testResolvers())
	_, nextA := scA.enumerateIPsCursor(selfscanCursor{Fingerprint: scA.fingerprint(), Round: 1}, 2)

	scB, _ := loadSelfscanScope(context.Background(), writeScope(t, "198.51.100.0/30\n"), testResolvers())
	ips, nextB := scB.enumerateIPsCursor(nextA, 2)
	if got, want := selfscanAddrStrings(ips), []string{"198.51.100.0", "198.51.100.1"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("reset window=%v want %v", got, want)
	}
	if nextB.Fingerprint != scB.fingerprint() {
		t.Fatalf("next fingerprint=%q want %q", nextB.Fingerprint, scB.fingerprint())
	}
}

func TestSelfscanScopeCursorStreamsHugeIPv6(t *testing.T) {
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, "2001:db8::/64\n"), testResolvers())
	if ips := sc.enumerateIPs(3); len(ips) != 0 {
		t.Fatalf("legacy enumerateIPs should skip huge IPv6, got %v", ips)
	}
	ips, next := sc.enumerateIPsCursor(selfscanCursor{Fingerprint: sc.fingerprint(), Round: 1}, 3)
	if got, want := selfscanAddrStrings(ips), []string{"2001:db8::", "2001:db8::1", "2001:db8::2"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("huge IPv6 first=%v want %v", got, want)
	}
	if next.Offset != "3" {
		t.Fatalf("huge IPv6 next offset=%q want 3", next.Offset)
	}
	ips, _ = sc.enumerateIPsCursor(next, 2)
	if got, want := selfscanAddrStrings(ips), []string{"2001:db8::3", "2001:db8::4"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("huge IPv6 second=%v want %v", got, want)
	}
}

func TestSelfscanScopeCursorDedupesWithinCycle(t *testing.T) {
	sc, _ := loadSelfscanScope(context.Background(), writeScope(t, "192.0.2.0/30\n192.0.2.0/29\n"), testResolvers())
	ips, next := sc.enumerateIPsCursor(selfscanCursor{Fingerprint: sc.fingerprint(), Round: 1}, 5)
	if got, want := selfscanAddrStrings(ips), []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}; len(got) != len(want) || got[0] != want[0] || got[4] != want[4] {
		t.Fatalf("dedup window=%v want %v", got, want)
	}
	if next.PrefixIndex != 1 || next.Offset != "5" {
		t.Fatalf("dedup next=%+v", next)
	}
}

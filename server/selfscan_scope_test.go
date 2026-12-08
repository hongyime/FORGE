package server

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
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

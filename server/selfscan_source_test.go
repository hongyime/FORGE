package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestSelfscanExtractIP(t *testing.T) {
	cases := []struct {
		ipf, host, matched, want string
	}{
		{"203.0.113.5", "", "", "203.0.113.5"},
		{"", "https://203.0.113.9:8443/login", "", "203.0.113.9"},
		{"", "", "203.0.113.10:80", "203.0.113.10"},
		{"", "example.com", "http://example.com/x", ""},
		{"not-an-ip", "198.51.100.2", "", "198.51.100.2"},
	}
	for _, c := range cases {
		if got := selfscanExtractIP(c.ipf, c.host, c.matched); got != c.want {
			t.Errorf("selfscanExtractIP(%q,%q,%q)=%q want %q", c.ipf, c.host, c.matched, got, c.want)
		}
	}
}

func TestDedupeUpperCVEs(t *testing.T) {
	got := dedupeUpperCVEs([]string{"cve-2024-1", "CVE-2024-1", " cve-2024-2 ", "", "CVE-2024-2"})
	want := []string{"CVE-2024-1", "CVE-2024-2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSelfscanPreScan_BoundedAndFiltered(t *testing.T) {
	// Only 203.0.113.5:443 is "open".
	orig := selfscanDialer
	defer func() { selfscanDialer = orig }()
	selfscanDialer = func(_ context.Context, host string, port int) bool {
		return host == "203.0.113.5" && port == 443
	}
	s := &Server{}
	ips := []netip.Addr{
		netip.MustParseAddr("203.0.113.5"),
		netip.MustParseAddr("203.0.113.6"),
	}
	live := s.selfscanPreScan(context.Background(), ips, []int{80, 443})
	if len(live) != 1 || live[0].ip.String() != "203.0.113.5" || live[0].port != 443 {
		t.Fatalf("expected only 203.0.113.5:443 live, got %+v", live)
	}
}

func TestSelfscanConfirm_MapsMatches(t *testing.T) {
	orig := selfscanNucleiRunner
	defer func() { selfscanNucleiRunner = orig }()
	selfscanNucleiRunner = func(_ context.Context, _ string, cveIDs []string) ([]byte, error) {
		// nuclei emits one JSONL finding per match.
		return []byte(
			`{"template-id":"CVE-2024-1111","ip":"203.0.113.5","host":"https://203.0.113.5:443","matched-at":"203.0.113.5:443"}` + "\n" +
				`{"template-id":"cve-2024-2222","host":"http://198.51.100.9:80/x","matched-at":"198.51.100.9:80"}` + "\n" +
				`garbage line that must be ignored` + "\n",
		), nil
	}
	s := &Server{}
	live := []liveHost{
		{ip: netip.MustParseAddr("203.0.113.5"), port: 443},
		{ip: netip.MustParseAddr("198.51.100.9"), port: 80},
	}
	matches, err := s.selfscanConfirm(context.Background(), live, []string{"CVE-2024-1111", "CVE-2024-2222"})
	if err != nil {
		t.Fatal(err)
	}
	if matches["203.0.113.5:443"] != "CVE-2024-1111" {
		t.Errorf("want CVE-2024-1111 for 203.0.113.5:443, got %q", matches["203.0.113.5:443"])
	}
	if matches["198.51.100.9:80"] != "CVE-2024-2222" {
		t.Errorf("want CVE-2024-2222 (upper) for 198.51.100.9:80, got %q", matches["198.51.100.9:80"])
	}
}

// Documents the final emit-time scope gate: a confirmed match outside the
// attested scope is dropped before it can reach the feed.
func TestSelfscanConfirm_EmitScopeGate(t *testing.T) {
	orig := selfscanNucleiRunner
	defer func() { selfscanNucleiRunner = orig }()
	selfscanNucleiRunner = func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return []byte(
			`{"template-id":"CVE-2024-1111","ip":"203.0.113.5","matched-at":"203.0.113.5:443"}` + "\n" +
				`{"template-id":"CVE-2024-1111","ip":"8.8.8.8","matched-at":"8.8.8.8:443"}` + "\n",
		), nil
	}
	scope, _ := loadSelfscanScope(context.Background(), writeScope(t, "203.0.113.0/24\n"), testResolvers())
	s := &Server{}
	live := []liveHost{
		{ip: netip.MustParseAddr("203.0.113.5"), port: 443},
		{ip: netip.MustParseAddr("8.8.8.8"), port: 443},
	}
	matches, _ := s.selfscanConfirm(context.Background(), live, []string{"CVE-2024-1111"})

	var emitted []string
	for host := range matches {
		if scope.containsHost(host) {
			emitted = append(emitted, host)
		}
	}
	sort.Strings(emitted)
	want := []string{"203.0.113.5:443"}
	if !reflect.DeepEqual(emitted, want) {
		t.Fatalf("emit gate: got %v want %v (8.8.8.8 must be dropped)", emitted, want)
	}
}

func TestSelfscanPorts_EnvOverride(t *testing.T) {
	t.Setenv(selfscanPortsEnv, "22, 6379 ,bad,70000")
	got := selfscanPorts()
	want := []int{22, 6379}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	t.Setenv(selfscanPortsEnv, "")
	if len(selfscanPorts()) != 4 {
		t.Fatalf("default ports expected, got %v", selfscanPorts())
	}
}

func TestSelfscanConfirm_NoLiveNoop(t *testing.T) {
	s := &Server{}
	m, err := s.selfscanConfirm(context.Background(), nil, []string{"CVE-2024-1"})
	if err != nil || len(m) != 0 {
		t.Fatalf("empty live should be a no-op, got %v err=%v", m, err)
	}
}

type selfscanFakeSchedState struct {
	values map[string]string
}

func (f *selfscanFakeSchedState) GetSchedState(key string) (string, error) {
	return f.values[key], nil
}

func (f *selfscanFakeSchedState) SetSchedState(key, value string) error {
	f.values[key] = value
	return nil
}

func TestSelfscanCursorPersistenceRoundTrip(t *testing.T) {
	state := &selfscanFakeSchedState{values: map[string]string{}}
	if got := loadSelfscanCursor(state, "fp-a"); got.Fingerprint != "fp-a" || got.Round != 1 || got.PrefixIndex != 0 || got.Offset != "0" {
		t.Fatalf("empty load=%+v", got)
	}
	want := selfscanCursor{Fingerprint: "fp-a", Round: 2, PrefixIndex: 3, Offset: "42"}
	if err := saveSelfscanCursor(state, want); err != nil {
		t.Fatal(err)
	}
	if got := loadSelfscanCursor(state, "fp-a"); got != want {
		t.Fatalf("round trip=%+v want %+v", got, want)
	}
}

func TestSelfscanProbeModeEnv(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"syn", selfscanProbeModeSYN},
		{"SYN", selfscanProbeModeSYN},
		{"tcp", selfscanProbeModeTCP},
		{"bogus", selfscanProbeModeTCP},
		{"", selfscanProbeModeTCP},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(selfscanProbeModeEnv, tc.value)
			if got := selfscanProbeMode(); got != tc.want {
				t.Fatalf("probe mode %q=%q want %q", tc.value, got, tc.want)
			}
		})
	}
	t.Setenv(selfscanUDPPortsEnv, "53, 123,bad,53,70000")
	if got, want := selfscanUDPPorts(), []int{53, 123}; !reflect.DeepEqual(got, want) {
		t.Fatalf("udp ports=%v want %v", got, want)
	}
}

func TestSelfscanPreScan_SYNModeUsesRunner(t *testing.T) {
	t.Setenv(selfscanProbeModeEnv, "syn")
	origSYN := selfscanSYNScan
	defer func() { selfscanSYNScan = origSYN }()
	origDialer := selfscanDialer
	defer func() { selfscanDialer = origDialer }()
	dialerCalled := false
	selfscanDialer = func(_ context.Context, _ string, _ int) bool {
		dialerCalled = true
		return false
	}
	selfscanSYNScan = func(_ context.Context, _ []netip.Addr, _ []int) ([]liveHost, error) {
		return []liveHost{{ip: netip.MustParseAddr("203.0.113.9"), port: 443}}, nil
	}
	s := &Server{}
	live := s.selfscanPreScan(context.Background(), []netip.Addr{netip.MustParseAddr("203.0.113.5")}, []int{443})
	if dialerCalled {
		t.Fatal("SYN success must not fall back to TCP dialer")
	}
	if len(live) != 1 || live[0].ip.String() != "203.0.113.9" || live[0].port != 443 {
		t.Fatalf("syn live=%+v", live)
	}
}

func TestSelfscanPreScan_SYNModeFallsBackToTCPOnError(t *testing.T) {
	t.Setenv(selfscanProbeModeEnv, "syn")
	origSYN := selfscanSYNScan
	defer func() { selfscanSYNScan = origSYN }()
	origDialer := selfscanDialer
	defer func() { selfscanDialer = origDialer }()
	selfscanSYNScan = func(_ context.Context, _ []netip.Addr, _ []int) ([]liveHost, error) {
		return nil, errors.New("raw socket unavailable")
	}
	selfscanDialer = func(_ context.Context, host string, port int) bool {
		return host == "203.0.113.5" && port == 443
	}
	s := &Server{}
	live := s.selfscanPreScan(context.Background(), []netip.Addr{netip.MustParseAddr("203.0.113.5")}, []int{443})
	if len(live) != 1 || live[0].ip.String() != "203.0.113.5" || live[0].port != 443 {
		t.Fatalf("fallback live=%+v", live)
	}
}

func TestParseSelfscanSYNOutput(t *testing.T) {
	out := []byte("Host: 203.0.113.5 ()\tPorts: 80/open/tcp//http///, 443/open/tcp//https///, 22/closed/tcp//ssh///\n")
	got := parseSelfscanSYNOutput(out)
	if len(got) != 2 || got[0].ip.String() != "203.0.113.5" || got[0].port != 80 || got[1].port != 443 {
		t.Fatalf("parsed=%+v", got)
	}
}

func TestSelfscanUDPProbe_Responds(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 512)
		_, addr, err := conn.ReadFrom(buf)
		if err == nil {
			_, _ = conn.WriteTo([]byte("ok"), addr)
		}
	}()
	s := &Server{}
	live := s.selfscanUDPProbe(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []int{port})
	if len(live) != 1 || live[0].ip.String() != "127.0.0.1" || live[0].port != port {
		t.Fatalf("udp live=%+v want 127.0.0.1:%d", live, port)
	}
}

func TestSelfscanTemplatedCVEs(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		"http/cves/2024/CVE-2024-12345.yaml":    "id: cve-2024-12345\n",
		"network/cves/2021/CVE-2021-44228.yaml": "id: cve-2021-44228\n",
		"http/cves/2024/not-a-cve.yaml":         "id: other\n",
	} {
		p := dir + "/" + rel
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := selfscanTemplatedCVEs(dir)
	if !got["CVE-2024-12345"] || !got["CVE-2021-44228"] || len(got) != 2 {
		t.Fatalf("templated=%v want exactly the two CVE ids", got)
	}
	if len(selfscanTemplatedCVEs("")) != 0 || len(selfscanTemplatedCVEs(dir+"/missing")) != 0 {
		t.Fatal("empty/missing dir must yield empty set")
	}
}

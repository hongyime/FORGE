package server

import (
	"context"
	"net/netip"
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

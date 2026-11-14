package server

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestDenseNeighborhoodOrgRequiresMoreThanFiveHosts(t *testing.T) {
	hosts := map[string]struct{}{}
	for i := 0; i < 5; i++ {
		hosts[fmt.Sprintf("acme|192.0.2.%d", i+1)] = struct{}{}
	}
	if _, _, ok := denseNeighborhoodOrg(hosts); ok {
		t.Fatal("five hosts must not trigger /16 expansion")
	}
	hosts["acme|192.0.2.6"] = struct{}{}
	org, count, ok := denseNeighborhoodOrg(hosts)
	if !ok || org != "acme" || count != 6 {
		t.Fatalf("dense org = (%q, %d, %v), want (acme, 6, true)", org, count, ok)
	}
}

func TestScanNeighborhoodHostsBoundsWorkers(t *testing.T) {
	var active, peak atomic.Int32
	hosts := make([]neighborhoodHost, 8)
	for i := range hosts {
		hosts[i] = neighborhoodHost{ip: fmt.Sprintf("192.0.2.%d", i+1), port: 80}
	}
	got := scanNeighborhoodHosts(context.Background(), hosts, 2, func(_ context.Context, _ neighborhoodHost) ([]byte, error) {
		n := active.Add(1)
		for prev := peak.Load(); n > prev && !peak.CompareAndSwap(prev, n); prev = peak.Load() {
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		return []byte("80/tcp open http test"), nil
	})
	if len(got) != len(hosts) {
		t.Fatalf("results = %d, want %d", len(got), len(hosts))
	}
	if peak.Load() > 2 {
		t.Fatalf("peak concurrent scans = %d, want at most 2", peak.Load())
	}
}

func TestParseMasscanHostsRejectsMalformedLines(t *testing.T) {
	got := parseMasscanHosts([]byte("Discovered open port 443/tcp on 192.0.2.10\nbad\nDiscovered open port nope/tcp on 192.0.2.11\n"))
	if len(got) != 1 || got[0].ip != "192.0.2.10" || got[0].port != 443 {
		t.Fatalf("parsed hosts = %#v", got)
	}
}

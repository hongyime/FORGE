package server

import (
	"fmt"
	"testing"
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

func TestParseMasscanHostsRejectsMalformedLines(t *testing.T) {
	got := parseMasscanHosts([]byte("Discovered open port 443/tcp on 192.0.2.10\nbad\nDiscovered open port nope/tcp on 192.0.2.11\n"))
	if len(got) != 1 || got[0].ip != "192.0.2.10" || got[0].port != 443 {
		t.Fatalf("parsed hosts = %#v", got)
	}
}

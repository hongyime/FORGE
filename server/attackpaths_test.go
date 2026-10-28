package server

import (
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"forge/db"
)

func findAttackPath(paths []attackPath, from, to string) (attackPath, bool) {
	for _, p := range paths {
		if p.From == from && p.To == to {
			return p, true
		}
	}
	return attackPath{}, false
}

func reverseAssets(in []*db.Asset) []*db.Asset {
	out := make([]*db.Asset, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	return out
}

func TestComputeAttackPathsTwoHops(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com", RootDomain: "example.com"},
		{ID: 2, Type: "subdomain", Domain: "admin.example.com", RootDomain: "example.com"},
		{ID: 3, Type: "service", URL: "https://admin.example.com", Domain: "admin.example.com", AppName: "vpn"},
	}

	paths := computeAttackPaths(assets, defaultTierZeroKeywords, 200)
	p, ok := findAttackPath(paths, "domain:example.com", "service:https://admin.example.com")
	if !ok {
		t.Fatalf("missing root-to-service path in %#v", paths)
	}
	wantHops := []string{"domain:example.com", "domain:admin.example.com", "service:https://admin.example.com"}
	if !reflect.DeepEqual(p.Hops, wantHops) {
		t.Fatalf("hops = %#v, want %#v", p.Hops, wantHops)
	}
	wantReasons := []string{"subdomain_of", "hosts"}
	if !reflect.DeepEqual(p.Reasons, wantReasons) {
		t.Fatalf("reasons = %#v, want %#v", p.Reasons, wantReasons)
	}
	if math.Abs(p.Score-1.3) > 1e-9 {
		t.Fatalf("score = %v, want 1.3", p.Score)
	}
}

func TestComputeAttackPathsDisconnected(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "lonely.example", RootDomain: "lonely.example"},
		{ID: 2, Type: "app", AppName: "vpn"},
	}
	paths := computeAttackPaths(assets, defaultTierZeroKeywords, 200)
	if len(paths) != 0 {
		t.Fatalf("expected no paths, got %#v", paths)
	}
}

func TestComputeAttackPathsTieBreakDeterminism(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com", RootDomain: "example.com"},
		{ID: 2, Type: "subdomain", Domain: "a.example.com", RootDomain: "example.com"},
		{ID: 3, Type: "subdomain", Domain: "b.example.com", RootDomain: "example.com"},
		{ID: 4, Type: "service", URL: "https://a.example.com", Domain: "a.example.com", AppName: "vpn"},
		{ID: 5, Type: "service", URL: "https://b.example.com", Domain: "b.example.com", AppName: "admin"},
	}

	first := computeAttackPaths(assets, defaultTierZeroKeywords, 200)
	second := computeAttackPaths(reverseAssets(assets), defaultTierZeroKeywords, 200)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("path output is not deterministic:\n first=%#v\n second=%#v", first, second)
	}
	p, ok := findAttackPath(first, "domain:example.com", "service:https://a.example.com")
	if !ok {
		t.Fatalf("expected the lexicographically smaller target to win, got %#v", first)
	}
	if len(p.Hops) != 3 {
		t.Fatalf("expected 2 edges, got %#v", p.Hops)
	}
}

func chainAssets(edges int) []*db.Asset {
	out := []*db.Asset{{ID: 1, Type: "root_domain", Domain: "n0.example.com", RootDomain: "n0.example.com"}}
	for i := 1; i <= edges; i++ {
		out = append(out, &db.Asset{
			ID:         int64(i + 1),
			Type:       "subdomain",
			Domain:     "n" + strconv.Itoa(i) + ".example.com",
			RootDomain: "n" + strconv.Itoa(i-1) + ".example.com",
		})
	}
	out[len(out)-1].AppName = "vpn"
	return out
}

func TestComputeAttackPathsHopCap(t *testing.T) {
	atLimit := chainAssets(maxAttackHops)
	paths := computeAttackPaths(atLimit, defaultTierZeroKeywords, 200)
	if _, ok := findAttackPath(paths, "domain:n0.example.com", "domain:n12.example.com"); !ok {
		t.Fatalf("expected a %d-hop path at the cap", maxAttackHops)
	}

	overLimit := chainAssets(maxAttackHops + 1)
	paths = computeAttackPaths(overLimit, defaultTierZeroKeywords, 200)
	if _, ok := findAttackPath(paths, "domain:n0.example.com", "domain:n13.example.com"); ok {
		t.Fatalf("expected %d-hop path to be dropped", maxAttackHops+1)
	}
}

func TestAttackPathTierZeroMatching(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "app", AppName: "Domain-Controller"},
		{ID: 2, Type: "app", AppName: "vpn"},
		{ID: 3, Type: "app", AppName: "administrator"},
		{ID: 4, Type: "app", AppName: "admin-panel"},
		{ID: 5, Type: "app", AppName: "k8s-app", Category: "Kubernetes"},
		{ID: 6, Type: "app", AppName: "circle"},
		{ID: 7, Type: "app", AppName: "ci"},
	}
	got := tierZeroNodeIDs(assets, nil)
	want := []string{"app:admin-panel", "app:ci", "app:domain-controller", "app:k8s-app", "app:vpn"}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tier zero = %#v, want %#v", got, want)
	}
}

func TestGraphExportShape(t *testing.T) {
	company := int64(7)
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com", RootDomain: "example.com"},
		{ID: 2, Type: "subdomain", Domain: "admin.example.com", RootDomain: "example.com"},
		{ID: 3, Type: "service", URL: "https://admin.example.com", Domain: "admin.example.com", IP: "10.0.0.5", CompanyID: &company},
		{ID: 4, Type: "ip", IP: "10.0.0.5", CSegment: "10.0.0.0/24", CompanyID: &company},
		{ID: 5, Type: "ip", IP: "10.0.0.6", CSegment: "10.0.0.0/24", CompanyID: &company},
		{ID: 6, Type: "app", AppName: "vpn", CompanyID: &company},
	}
	exp := buildGraphExport(assets)
	if len(exp.Nodes) != 7 {
		t.Fatalf("nodes = %d, want 7: %#v", len(exp.Nodes), exp.Nodes)
	}
	if len(exp.Edges) != 13 {
		t.Fatalf("edges = %d, want 13: %#v", len(exp.Edges), exp.Edges)
	}
	for i := 1; i < len(exp.Nodes); i++ {
		if exp.Nodes[i-1].ID > exp.Nodes[i].ID {
			t.Fatalf("nodes are not sorted at %d: %#v", i, exp.Nodes)
		}
	}
	for i := 1; i < len(exp.Edges); i++ {
		a, b := exp.Edges[i-1], exp.Edges[i]
		if a.Source > b.Source || (a.Source == b.Source && a.Target > b.Target) ||
			(a.Source == b.Source && a.Target == b.Target && a.Type > b.Type) {
			t.Fatalf("edges are not sorted at %d: %#v", i, exp.Edges)
		}
	}

	nodesCSV := strings.Split(strings.TrimSpace(neo4jNodesCSV(exp)), "\n")
	if len(nodesCSV) != len(exp.Nodes)+1 || nodesCSV[0] != ":ID,:LABEL" {
		t.Fatalf("unexpected nodes CSV: %#v", nodesCSV)
	}
	edgesCSV := strings.Split(strings.TrimSpace(neo4jEdgesCSV(exp)), "\n")
	if len(edgesCSV) != len(exp.Edges)+1 || edgesCSV[0] != ":START_ID,:END_ID,:TYPE" {
		t.Fatalf("unexpected edges CSV: %#v", edgesCSV)
	}
}

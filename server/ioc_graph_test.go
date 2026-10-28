package server

import (
	"strconv"
	"testing"
	"time"

	"forge/db"
)

func iocTestAsset(id int64, typ, domain, ip, rawURL string) *db.Asset {
	return &db.Asset{
		ID: id, Type: typ, Domain: domain, IP: ip, URL: rawURL,
		CreatedAt: "2026-10-01 10:00:00+00",
		LastSeen:  "2026-10-20 12:00:00+00",
	}
}

func TestBuildIOCGraphMergesAssetsEntitiesAndHashes(t *testing.T) {
	assets := []*db.Asset{
		iocTestAsset(1, "root_domain", "example.com", "1.2.3.4", ""),
		iocTestAsset(2, "service", "", "1.2.3.4", "https://app.example.com/login"),
		iocTestAsset(3, "ip", "", "5.6.7.8", ""),
	}
	entities := []*db.IOCEntity{
		{Type: "email", Value: "bob@example.com", Canonical: "bob@example.com", Source: "evidence",
			SourceRef: "scans/login.txt", FirstSeen: time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)},
		{Type: "tls_cert", Value: "ff00", Canonical: "ff00", Source: "tls", SourceRef: "example.com",
			Attrs:     map[string]any{"host": "example.com"},
			FirstSeen: time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)},
		{Type: "org", Value: "EXAMPLE-NET", Canonical: "EXAMPLE-NET", Source: "rdap", SourceRef: "1.2.3.4",
			Attrs:     map[string]any{"ip": "1.2.3.4", "country": "US"},
			FirstSeen: time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)},
	}
	evidence := []iocEvidenceFile{{Path: "scans/login.txt", Size: 100, SHA256: "abcdef0123456789",
		ModTime: time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC)}}

	g := buildIOCGraph(iocBuildInput{
		TaskID: "t1", Assets: assets, Entities: entities, Evidence: evidence, Hops: 3,
	})

	rels := map[string]bool{}
	types := map[string]int{}
	for _, e := range g.Edges {
		rels[e.Relation] = true
		if e.Confidence <= 0 || e.Confidence > 1 {
			t.Fatalf("bad confidence: %+v", e)
		}
	}
	for _, n := range g.Nodes {
		types[n.Type]++
		if n.FirstSeen == "" || n.LastSeen == "" {
			t.Errorf("node %s is missing seen timestamps: %+v", n.ID, n)
		}
		if n.Canonical == "" {
			t.Errorf("node %s is missing a canonical value", n.ID)
		}
	}
	for _, want := range []string{"resolves_to", "belongs_to", "hosted_on", "observed_in", "issued_for", "owned_by"} {
		if !rels[want] {
			t.Errorf("missing relation %q", want)
		}
	}
	for _, want := range []string{"domain", "ip", "url", "hash", "email", "tls_cert", "org", "task"} {
		if types[want] == 0 {
			t.Errorf("missing node type %q (types=%v)", want, types)
		}
	}

	emailEdgeFound := false
	for _, e := range g.Edges {
		if e.Evidence != nil && e.Evidence.FilePath == "scans/login.txt" && e.Relation == "observed_in" {
			emailEdgeFound = true
		}
	}
	if !emailEdgeFound {
		t.Fatal("evidence-backed edge must carry a file_path reference")
	}
	assetEdgeFound := false
	for _, e := range g.Edges {
		if e.Evidence != nil && e.Evidence.AssetID != nil && *e.Evidence.AssetID > 0 {
			assetEdgeFound = true
		}
	}
	if !assetEdgeFound {
		t.Fatal("asset-derived edge must carry an asset_id reference")
	}
}

func TestBuildIOCGraphCanonicalizesDuplicates(t *testing.T) {
	assets := []*db.Asset{
		iocTestAsset(1, "root_domain", "Example.COM", "", ""),
		iocTestAsset(2, "subdomain", "Example.COM", "", ""),
	}
	g := buildIOCGraph(iocBuildInput{TaskID: "t1", Assets: assets, Hops: 3})
	count := 0
	for _, n := range g.Nodes {
		if n.Type == "domain" && n.Canonical == "example.com" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("duplicate domain variants should collapse to one node, got %d", count)
	}
}

func TestBuildIOCGraphExcludesCDNAndRecordsRejection(t *testing.T) {
	assets := []*db.Asset{
		iocTestAsset(1, "root_domain", "example.com", "", ""),
		iocTestAsset(2, "subdomain", "assets.cloudfront.net", "", ""),
	}
	pivots := []*db.RejectedPivot{
		{EntityType: "domain", EntityValue: "cdn.example.com", Reason: "cdn_or_shared_host"},
	}
	g := buildIOCGraph(iocBuildInput{TaskID: "t1", Assets: assets, Pivots: pivots, Hops: 3})

	for _, n := range g.Nodes {
		if n.Canonical == "assets.cloudfront.net" {
			t.Fatal("CDN node must not be rendered")
		}
	}
	reasons := map[string]string{}
	for _, r := range g.Rejected {
		reasons[r.Value] = r.Reason
	}
	if reasons["assets.cloudfront.net"] != "cdn_or_shared_host" {
		t.Fatalf("CDN node missing from rejected list: %#v", g.Rejected)
	}
	if reasons["cdn.example.com"] != "cdn_or_shared_host" {
		t.Fatalf("persisted rejected pivot missing: %#v", g.Rejected)
	}
}

func TestBuildIOCGraphSeedHops(t *testing.T) {
	assets := []*db.Asset{iocTestAsset(1, "root_domain", "example.com", "1.2.3.4", "")}
	evidence := []iocEvidenceFile{{Path: "dump.txt", Size: 10, SHA256: "hash"}}

	g1 := buildIOCGraph(iocBuildInput{TaskID: "t1", Assets: assets, Evidence: evidence, Seed: "domain:example.com", Hops: 1})
	for _, n := range g1.Nodes {
		if n.Type == "hash" {
			t.Fatal("hash is outside one hop from the domain seed")
		}
	}
	g3 := buildIOCGraph(iocBuildInput{TaskID: "t1", Assets: assets, Evidence: evidence, Seed: "domain:example.com", Hops: 3})
	found := false
	for _, n := range g3.Nodes {
		if n.Type == "hash" {
			found = true
		}
	}
	if !found {
		t.Fatal("hash reachable through the task node within three hops")
	}
}

func TestBuildIOCGraphEdgeCap(t *testing.T) {
	var assets []*db.Asset
	for i := int64(1); i <= 400; i++ {
		assets = append(assets, iocTestAsset(i, "root_domain", "d"+strconv.FormatInt(i, 10)+".example", "10.0.0."+strconv.FormatInt(i%250, 10), ""))
	}
	g := buildIOCGraph(iocBuildInput{TaskID: "t1", Assets: assets, Hops: 3})
	if len(g.Edges) > maxIOCEdges {
		t.Fatalf("edge cap exceeded: %d", len(g.Edges))
	}
	if !g.Truncated {
		t.Fatal("expected truncated=true once the cap is hit")
	}
}

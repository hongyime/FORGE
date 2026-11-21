package server

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"forge/db"
)

func TestTrustGraphPathUsesStoredRelationships(t *testing.T) {
	m := leaseTestManager(t)
	prefix := fmt.Sprintf("trust-path-%d", time.Now().UnixNano())
	var source, middle, target int64
	for _, row := range []struct {
		id     *int64
		domain string
	}{{&source, prefix + "-source.example"}, {&middle, prefix + "-middle.example"}, {&target, prefix + "-target.example"}} {
		if err := m.pg.QueryRow(`INSERT INTO assets (type, domain, created_at, updated_at) VALUES ('subdomain', $1, now(), now()) RETURNING id`, row.domain).Scan(row.id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE domain LIKE $1`, prefix+"%") })
	for _, edge := range []db.AssetRelationship{{FromAssetID: source, ToAssetID: middle, EdgeType: db.EdgeTypeTrusts, Weight: 0.8}, {FromAssetID: middle, ToAssetID: target, EdgeType: db.EdgeTypeDelegatesTo, Weight: 0.5}} {
		if _, err := m.pg.CreateAssetRelationship(edge); err != nil {
			t.Fatal(err)
		}
	}
	result, err := trustGraphPath(m.pg, &TrustGraphRequest{SourceID: fmt.Sprint(source), TargetID: fmt.Sprint(target)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got TrustGraphResult
	if err := json.Unmarshal([]byte(result.Flatten()), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "found" || len(got.Paths) != 1 || got.Paths[0].Length != 2 || got.Paths[0].TotalTrust != 0.4 {
		t.Fatalf("path = %#v", got)
	}
}

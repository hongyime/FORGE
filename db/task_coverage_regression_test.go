package db

import (
	"fmt"
	"testing"
	"time"
)

func TestAttachedAssetsAndKeywordScopeAppearInCoverage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	prior, hadPrior, err := d.GetSetting(KeywordScopeMatchFieldsSetting)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadPrior {
			_ = d.SetSetting(KeywordScopeMatchFieldsSetting, prior)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, KeywordScopeMatchFieldsSetting)
		}
	})
	if err := d.SetSetting(KeywordScopeMatchFieldsSetting, "hostname,service_name,url"); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("coverage membership", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	assets := d.Assets()
	stamp := time.Now().UnixNano()

	attachedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("attached-%d.example.test", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{attachedID}) })
	if _, err := assets.AttachAssetsToTask(task.ID, []int64{attachedID}, "coverage regression"); err != nil {
		t.Fatal(err)
	}

	keyword := fmt.Sprintf("needle-%d", stamp)
	var hostnameID, serviceID, urlID int64
	for _, row := range []struct {
		domain, service, rawURL string
		id                      *int64
	}{
		{domain: keyword + ".example.test", id: &hostnameID},
		{service: keyword, id: &serviceID},
		{rawURL: "https://example.test/" + keyword, id: &urlID},
	} {
		if err := d.QueryRow(`INSERT INTO assets(type, domain, service_name, url) VALUES('service', NULLIF($1,''), NULLIF($2,''), NULLIF($3,'')) RETURNING id`, row.domain, row.service, row.rawURL).Scan(row.id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{hostnameID, serviceID, urlID}) })
	if _, err := assets.AddAgentScope(task.ID, "keyword", keyword, "test", "manual"); err != nil {
		t.Fatal(err)
	}

	coverage, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil || coverage.Denominator != 4 {
		t.Fatalf("coverage=%+v err=%v, want four assets", coverage, err)
	}
	matched, err := assets.GetByIDsInScope(task.ID, []int64{hostnameID, serviceID, urlID})
	if err != nil || len(matched) != 3 {
		t.Fatalf("keyword scope matches=%+v err=%v", matched, err)
	}

	graph, err := assets.BuildCoverageGraph(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[int64]CoverageGraphNode{}
	for _, node := range graph.Nodes {
		states[node.AssetID] = node
	}
	if node := states[attachedID]; node.InScope || node.Membership != "attached" {
		t.Fatalf("attached node=%+v, want attached out-of-scope membership", node)
	}
	for _, id := range []int64{hostnameID, serviceID, urlID} {
		if node := states[id]; !node.InScope || node.Membership != "scope" {
			t.Fatalf("keyword node=%+v, want declared scope membership", node)
		}
	}

	if err := d.SetSetting(KeywordScopeMatchFieldsSetting, "url"); err != nil {
		t.Fatal(err)
	}
	matched, err = assets.GetByIDsInScope(task.ID, []int64{hostnameID, serviceID, urlID})
	if err != nil || len(matched) != 1 || matched[0].ID != urlID {
		t.Fatalf("url-only keyword config matches=%+v err=%v", matched, err)
	}
}

func TestCoverageGraphTruncationIsExplicit(t *testing.T) {
	graph := &CoverageGraphData{
		Nodes: make([]CoverageGraphNode, MaxCoverageGraphNodes+1),
		Edges: make([]CoverageGraphEdge, MaxCoverageGraphEdges+1),
	}
	for i := range graph.Nodes {
		graph.Nodes[i].Key = fmt.Sprintf("a:%d", i)
	}
	for i := range graph.Edges {
		graph.Edges[i] = CoverageGraphEdge{Src: "a:0", Dst: "a:1"}
	}
	graph.truncate()
	if !graph.Truncated || graph.NodeCount != MaxCoverageGraphNodes+1 || graph.EdgeCount != MaxCoverageGraphEdges+1 {
		t.Fatalf("truncation metadata=%+v", graph)
	}
	if len(graph.Nodes) != MaxCoverageGraphNodes || len(graph.Edges) != MaxCoverageGraphEdges {
		t.Fatalf("capped graph nodes=%d edges=%d", len(graph.Nodes), len(graph.Edges))
	}
}

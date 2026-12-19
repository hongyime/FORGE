package server

import (
	"context"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
)

func TestTrafficReplayAuthorizationUsesCurrentTaskScope(t *testing.T) {
	_, m := newCreationTestServer(t)
	first, err := m.CreateTask("replay scope first", "first", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.CreateTask("replay scope second", "second", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	firstID := mustTaskID(t, first.ID)
	secondID := mustTaskID(t, second.ID)
	cleanupTasks(t, m, []int64{firstID, secondID})
	firstAsset, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "first-replay.example", TaskID: firstID})
	if err != nil {
		t.Fatal(err)
	}
	secondAsset, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "second-replay.example", TaskID: secondID})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Assets().DeleteByIDs([]int64{firstAsset, secondAsset})
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: firstID})
	if err := m.authorizeTrafficReplay(ctx, "https://first-replay.example/health"); err != nil {
		t.Fatalf("in-scope replay denied: %v", err)
	}
	if err := m.authorizeTrafficReplay(ctx, "https://second-replay.example/health"); err == nil || !strings.Contains(err.Error(), "not in the current task scope") {
		t.Fatalf("cross-task replay error=%v", err)
	}
	if _, err := m.Assets().DeleteByIDs([]int64{firstAsset}); err != nil {
		t.Fatal(err)
	}
	if err := m.authorizeTrafficReplay(ctx, "https://first-replay.example/health"); err == nil || !strings.Contains(err.Error(), "not in the current task scope") {
		t.Fatalf("removed scope replay error=%v", err)
	}
}

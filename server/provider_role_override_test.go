package server

import (
	"fmt"
	"testing"
	"time"

	"forge/agent"
	"forge/db"
)

func TestProviderForProfileRoleUsesOverlayAndProviderWideInstanceKey(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:          fmt.Sprintf("role-overlay-%d", time.Now().UnixNano()),
		Format:        "openai",
		Model:         "role-test",
		BaseURL:       "https://base.example/v1",
		APIKey:        "base-key",
		MaxConcurrent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(id)
	if err := m.pg.ReplaceRoleOverrides(id, []db.LLMRoleOverride{{Role: "worker", BaseURL: "https://worker.example/v1/chat/completions", APIKey: "worker-key"}}); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, providerAdmissions: agent.NewProviderAdmissions()}
	_, worker, ok := s.providerForProfileRole(id, "worker")
	if !ok {
		t.Fatal("worker role provider unavailable")
	}
	_, planner, ok := s.providerForProfileRole(id, "planner")
	if !ok {
		t.Fatal("planner role provider unavailable")
	}
	if worker.BaseURL != "https://worker.example/v1" || worker.APIKey != "worker-key" {
		t.Fatalf("worker config=%+v", worker)
	}
	if planner.BaseURL != "https://base.example/v1" || planner.APIKey != "base-key" {
		t.Fatalf("planner config=%+v", planner)
	}
	if worker.InstanceKey == "" || worker.InstanceKey != planner.InstanceKey || worker.MaxConcurrent != 1 {
		t.Fatalf("role configs must share provider-wide admission identity: worker=%+v planner=%+v", worker, planner)
	}
}

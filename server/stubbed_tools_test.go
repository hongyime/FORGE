package server

import (
	"encoding/json"
	"testing"
)

func TestSeedWorkerStubbedToolsUnbind(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	// Seed stubbed tools directly into DB tools table to simulate an existing legacy database.
	for _, key := range []string{"supply_chain", "ios", "supplier_pivot"} {
		schema := json.RawMessage(`{"type":"object"}`)
		agents := json.RawMessage(`["worker","planner"]`)
		if err := pg.SeedTool(key, "legacy stubbed tool", schema, agents); err != nil {
			t.Fatalf("seed tool %s: %v", key, err)
		}
	}

	// Reset flag to ensure migration runs
	_ = pg.SetSetting("stubbed_tools_unbind_v1", "false")

	s.seedWorkerStubbedToolsUnbind()

	for _, key := range []string{"supply_chain", "ios", "supplier_pivot"} {
		row, err := pg.GetTool(key)
		if err != nil {
			t.Fatalf("get tool %s: %v", key, err)
		}
		if row != nil {
			t.Fatalf("tool %s still exists in tools table after stubbed tools unbind", key)
		}
	}
}

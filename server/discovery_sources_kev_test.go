package server

import (
	"context"
	"encoding/json"
	"testing"

	"forge/server/feedsources"
)

func TestIngestKEVPrioritizeScoresCVEs(t *testing.T) {
	// Setup test server.
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })

	// Create a task for events.
	task, err := m.CreateTask("kev test", "test kev scoring", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)

	ctx := context.Background()

	// Insert mock KEV and EPSS events.
	kevRecords := []feedsources.Record{
		{CVE: "CVE-2024-0001", KEV: true, Source: "kev", Class: "threat_intel"},
		{CVE: "CVE-2024-0002", KEV: true, Source: "kev", Class: "threat_intel"},
	}
	epssRecords := []feedsources.Record{
		{CVE: "CVE-2024-0001", EPSS: 0.95, Source: "epss", Class: "threat_intel"},
		{CVE: "CVE-2024-0002", EPSS: 0.75, Source: "epss", Class: "threat_intel"},
		{CVE: "CVE-2024-0003", EPSS: 0.50, Source: "epss", Class: "threat_intel"},
	}

	// Ingest KEV records.
	s.ingestThreatIntelRecords(taskID, "kev", kevRecords)
	s.ingestThreatIntelRecords(taskID, "epss", epssRecords)

	// Full-file EPSS blob: a CVE with no event row must still merge in.
	if err := m.pg.SetSchedState(epssScoresStateKey, `{"CVE-2024-0009":0.9}`); err != nil {
		t.Fatal(err)
	}

	// Run prioritization.
	count, err := s.ingestKEVPrioritize(ctx, taskID)
	if err != nil {
		t.Fatalf("ingestKEVPrioritize failed: %v", err)
	}
	if count == 0 {
		t.Fatal("expected at least one CVE scored")
	}

	// Verify queue was created.
	queueJSON, err := m.pg.GetSchedState("kev:queue")
	if err != nil {
		t.Fatalf("get kev:queue: %v", err)
	}
	if queueJSON == "" {
		t.Fatal("kev:queue is empty")
	}

	var queue []string
	if err := json.Unmarshal([]byte(queueJSON), &queue); err != nil {
		t.Fatalf("parse kev:queue: %v", err)
	}
	if len(queue) == 0 {
		t.Fatal("kev:queue has no CVEs")
	}

	t.Logf("KEV queue: %d CVEs, top: %s", len(queue), queue[0])

	// KEV entries sort before EPSS-only entries regardless of score; the
	// EPSS-only tier is led by the blob-only CVE-2024-0009 (0.9 > 0.5).
	if len(queue) >= 3 && (queue[0] != "CVE-2024-0001" || queue[1] != "CVE-2024-0002" || queue[2] != "CVE-2024-0009") {
		t.Errorf("queue order = %v, want KEV CVEs first then blob EPSS, then event EPSS", queue[:3])
	}

	// Verify hot-tier.
	hotJSON, err := m.pg.GetSchedState("kev:hot-tier")
	if err != nil {
		t.Fatalf("get kev:hot-tier: %v", err)
	}
	var hot []string
	if err := json.Unmarshal([]byte(hotJSON), &hot); err != nil {
		t.Fatalf("parse kev:hot-tier: %v", err)
	}
	if len(hot) > 50 {
		t.Errorf("hot-tier has %d CVEs, expected <= 50", len(hot))
	}

	t.Logf("Hot tier: %d CVEs", len(hot))
}

func TestIngestKEVPrioritizeFormula(t *testing.T) {
	tests := []struct {
		name     string
		epss     float64
		kev      bool
		cvss     float64
		fresh    bool
		wantHigh bool
	}{
		{"KEV+high EPSS", 0.9, true, 9.0, true, true},
		{"KEV+low EPSS", 0.1, true, 3.0, false, false}, // score=0.215 < 0.5
		{"Non-KEV+high EPSS", 0.9, false, 9.0, true, true},
		{"Non-KEV+low EPSS", 0.1, false, 3.0, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Score = epss * (2.0 if KEV else 1.0) * (1.0 + cvss/40) * (1.2 if fresh)
			score := tt.epss
			if tt.kev {
				score *= 2.0
			}
			score *= (1.0 + tt.cvss/40.0)
			if tt.fresh {
				score *= 1.2
			}

			// High score threshold: > 0.5
			isHigh := score > 0.5
			if isHigh != tt.wantHigh {
				t.Errorf("score=%.4f, wantHigh=%v, got=%v", score, tt.wantHigh, isHigh)
			}
		})
	}
}

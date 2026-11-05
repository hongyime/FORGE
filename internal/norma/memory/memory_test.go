package memory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestStoreSaveScanAndIndex(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)

	// Scan empty
	mems, err := s.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(mems) != 0 {
		t.Errorf("expected 0 memories, got %d", len(mems))
	}

	// Save missing name -> error
	if err := s.Save(Memory{Content: "body"}); err == nil {
		t.Error("expected error saving memory without name")
	}

	// Save memory
	m1 := Memory{
		Name:        "Docker Setup",
		Description: "How docker is configured on local dev",
		Type:        TypeProject,
		Content:     "Docker engine runs on unix socket /var/run/docker.sock",
	}
	if err := s.Save(m1); err != nil {
		t.Fatalf("Save m1 failed: %v", err)
	}

	// Read by name
	read, err := s.Read("docker-setup")
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if read.Name != "Docker Setup" || read.Type != TypeProject {
		t.Errorf("unexpected read memory: %+v", read)
	}
	if !strings.Contains(read.Content, "unix socket") {
		t.Errorf("content missing in read: %q", read.Content)
	}

	// Check index
	idx := s.Index()
	if !strings.Contains(idx, "[Docker Setup](docker-setup.md)") {
		t.Errorf("index missing entry: %s", idx)
	}
}

func TestRelevantScoringAndTokenize(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)

	s.Save(Memory{
		Name:        "Postgres Auth",
		Description: "Database credentials and host",
		Type:        TypeReference,
		Content:     "connect via forge-postgres-1 on port 5432",
	})
	s.Save(Memory{
		Name:        "Vulnerability Scoring",
		Description: "CVSS guidelines",
		Type:        TypeFeedback,
		Content:     "severity calculation criteria",
	})

	// Stop words only -> nil
	if rel := s.Relevant("the and or", 5); len(rel) != 0 {
		t.Errorf("expected nil for stop words only, got %v", rel)
	}

	// Query postgres
	rel := s.Relevant("postgres database connection", 5)
	if len(rel) == 0 {
		t.Fatal("expected matching memories for postgres query")
	}
	if rel[0].Name != "Postgres Auth" {
		t.Errorf("top memory = %q, want 'Postgres Auth'", rel[0].Name)
	}
}

func TestMemoryTools(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := NewStore(dir)

	tools := Tools(s)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}

	recordTool := tools[1]
	if recordTool.Name() != "RecordMemory" {
		t.Fatalf("tools[1] name = %q, want 'RecordMemory'", recordTool.Name())
	}

	recInput := json.RawMessage(`{
		"name": "API Token",
		"description": "Auth header format",
		"type": "reference",
		"content": "Use Bearer <token>"
	}`)
	res, err := recordTool.Call(ctx, recInput, nil)
	if err != nil {
		t.Fatalf("recordTool.Call failed: %v", err)
	}
	if !strings.Contains(res.Content[0].Text, "Saved memory") {
		t.Errorf("unexpected record result: %+v", res)
	}

	recallTool := tools[0]
	if recallTool.Name() != "RecallMemory" {
		t.Fatalf("tools[0] name = %q, want 'RecallMemory'", recallTool.Name())
	}
	recallInput := json.RawMessage(`{"query":"auth token format"}`)
	res, err = recallTool.Call(ctx, recallInput, nil)
	if err != nil {
		t.Fatalf("recallTool.Call failed: %v", err)
	}
	if !strings.Contains(res.Content[0].Text, "API Token") {
		t.Errorf("unexpected recall result: %+v", res)
	}
}

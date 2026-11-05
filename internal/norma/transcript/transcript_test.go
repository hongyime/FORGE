package transcript

import (
	"context"
	"testing"

	"forge/internal/norma/llm"
)

func TestStorePaths(t *testing.T) {
	s := NewStore("/tmp/test-transcripts")
	if got := s.MainPath("sess-1"); got != "/tmp/test-transcripts/sess-1.jsonl" {
		t.Errorf("MainPath = %q, want %q", got, "/tmp/test-transcripts/sess-1.jsonl")
	}
	wantAgent := "/tmp/test-transcripts/sess-1/subagents/agent-sub-1.jsonl"
	if got := s.AgentPath("sess-1", "sub-1"); got != wantAgent {
		t.Errorf("AgentPath = %q, want %q", got, wantAgent)
	}
}

func TestStoreAppendAndLoad(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	mainFile := s.MainPath("s1")

	// Load non-existent file -> nil, nil
	recs, err := s.Load(mainFile)
	if err != nil || len(recs) != 0 {
		t.Fatalf("expected nil for non-existent file, got recs=%v, err=%v", recs, err)
	}

	// Empty append -> no-op
	if err := s.Append(mainFile); err != nil {
		t.Fatalf("Append empty failed: %v", err)
	}

	// Append records
	msg1 := llm.UserText("hello")
	u1 := llm.Usage{InputTokens: 10, OutputTokens: 5}
	r1 := Record{
		UUID:      "uuid-1",
		SessionID: "s1",
		Type:      "message",
		Message:   &msg1,
		Usage:     &u1,
	}
	r2 := Record{
		UUID:       "uuid-2",
		ParentUUID: "uuid-1",
		SessionID:  "s1",
		Type:       "boundary",
		Boundary:   &llm.BoundaryMeta{PreTokens: 100},
	}
	if err := s.Append(mainFile, r1, r2); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	loaded, err := s.Load(mainFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("Load got %d records, want 2", len(loaded))
	}
	if loaded[0].UUID != "uuid-1" || loaded[1].UUID != "uuid-2" {
		t.Errorf("unexpected loaded records: %+v", loaded)
	}

	// Test Messages() reconstruction
	msgs, totalUsage := Messages(loaded)
	if len(msgs) != 1 || msgs[0].Text() != "hello" {
		t.Fatalf("Messages got %+v, want 1 user message", msgs)
	}
	if totalUsage.InputTokens != 10 || totalUsage.OutputTokens != 5 {
		t.Fatalf("Messages usage got %+v, want input=10, output=5", totalUsage)
	}

	// Test LastUUID
	if got := LastUUID(loaded); got != "uuid-2" {
		t.Errorf("LastUUID = %q, want 'uuid-2'", got)
	}
	if got := LastUUID(nil); got != "" {
		t.Errorf("LastUUID(nil) = %q, want empty", got)
	}
}

func TestWriterAndResume(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)

	// Main session writer
	w := s.NewWriter("session-abc", "")
	w.RecordMessage(llm.UserText("first message"), llm.Usage{})
	w.RecordBoundary(llm.BoundaryMeta{PreTokens: 50})
	w.RecordMessage(llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("assistant reply")}}, llm.Usage{InputTokens: 20, OutputTokens: 10})

	if err := w.Err(); err != nil {
		t.Fatalf("writer reported error: %v", err)
	}

	mainFile := s.MainPath("session-abc")
	recs, err := s.Load(mainFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 records, got %d", len(recs))
	}
	if recs[0].ParentUUID != "" {
		t.Errorf("first record should have empty ParentUUID, got %q", recs[0].ParentUUID)
	}
	if recs[1].ParentUUID != recs[0].UUID {
		t.Errorf("second record should chain after first, got %q, want %q", recs[1].ParentUUID, recs[0].UUID)
	}
	if recs[2].ParentUUID != recs[1].UUID {
		t.Errorf("third record should chain after second, got %q, want %q", recs[2].ParentUUID, recs[1].UUID)
	}

	// ResumeWriter continues parent chain
	lastID := LastUUID(recs)
	resumer := s.ResumeWriter("session-abc", lastID)
	resumer.RecordMessage(llm.UserText("continued message"), llm.Usage{})

	recsAfterResume, err := s.Load(mainFile)
	if err != nil {
		t.Fatalf("Load after resume failed: %v", err)
	}
	if len(recsAfterResume) != 4 {
		t.Fatalf("expected 4 records after resume, got %d", len(recsAfterResume))
	}
	if recsAfterResume[3].ParentUUID != lastID {
		t.Errorf("resumed record parent = %q, want %q", recsAfterResume[3].ParentUUID, lastID)
	}

	// Subagent sidechain writer
	subWriter := s.NewWriter("session-abc", "agent-worker-1")
	subWriter.RecordMessage(llm.UserText("worker prompt"), llm.Usage{})
	if err := subWriter.Err(); err != nil {
		t.Fatalf("subagent writer error: %v", err)
	}

	subFile := s.AgentPath("session-abc", "agent-worker-1")
	subRecs, err := s.Load(subFile)
	if err != nil {
		t.Fatalf("Load subagent failed: %v", err)
	}
	if len(subRecs) != 1 || !subRecs[0].IsSidechain || subRecs[0].AgentID != "agent-worker-1" {
		t.Fatalf("unexpected subagent record: %+v", subRecs)
	}
}

func TestContextAndIDHelpers(t *testing.T) {
	ctx := context.Background()
	if id := SessionIDFrom(ctx); id != "" {
		t.Errorf("SessionIDFrom empty ctx = %q, want empty", id)
	}

	ctxWithID := WithSessionID(ctx, "test-sess-123")
	if id := SessionIDFrom(ctxWithID); id != "test-sess-123" {
		t.Errorf("SessionIDFrom ctx = %q, want 'test-sess-123'", id)
	}

	sID := NewSessionID()
	if len(sID) != 32 { // 16 bytes = 32 hex chars
		t.Errorf("NewSessionID len = %d, want 32", len(sID))
	}
	aID := NewAgentID()
	if len(aID) != 32 {
		t.Errorf("NewAgentID len = %d, want 32", len(aID))
	}
}

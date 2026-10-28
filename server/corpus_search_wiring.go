package server

import "encoding/json"

// corpusSearchDefaultAgents is the default per-agent binding for corpus_search.
// The worker is the executor that needs reference material (payloads, bypasses,
// recon commands) mid-intent. This matches the other read-only context host tools
// (the traffic tools and aws_enum), which also ship worker-only; per-agent
// bindings stay editable in the tool catalog UI.
var corpusSearchDefaultAgents = []string{"worker"}

// seedCorpusSearchTool seeds corpus_search into the tools table (first-insert
// only, exactly like seedCloudEnum and the traffic seeds) so ToolResolve can gate
// it by the per-agent binding. Re-running is a no-op: SeedTool uses ON CONFLICT
// DO NOTHING, so a user-edited row is never overwritten on restart.
//
// The tools table has no read-only column (only system/enabled/kind); the
// read-only contract lives in the CoreTool itself (roTool: ReadOnly + Concurrent
// both true, permission always Allowed), so nothing extra needs seeding here.
func (s *Server) seedCorpusSearchTool() error {
	t := corpusSearchTool()
	schema, _ := json.Marshal(t.InputSchema())
	bindings, _ := json.Marshal(corpusSearchDefaultAgents)
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings)
}

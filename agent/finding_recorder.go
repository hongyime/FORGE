package agent

import (
	"context"

	"forge/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Vulnerability traffic evidence (optional)**: When calling report_finding, if you have inspected and confirmed HTTP requests/responses that support the vulnerability conclusion, bind their real IDs in reproduction order via traffic_refs; domain and timestamp are candidate filters only and do not establish correlation. For non-HTTP vulnerabilities (e.g. TCP), or when traffic was uncaptured or has no exact match, omit or pass [], preserve command output/logs or other verifiable evidence in evidence, and note the reason for not binding. Do not guess IDs or re-probe targets solely to capture traffic."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }

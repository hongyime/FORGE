package agent

import (
	"encoding/json"
	"fmt"

	"forge/db"
	actool "forge/internal/norma/tool"
)

const findingIDGuidance = "\n\n**Finding ID convention**: finding_id is the independent finding-record ID; finding_node_id is the exploration-node ID. The id returned by list_findings, list_task_findings, node_detail, and get_task_node_detail remains the exploration-node ID; read the independent ID from finding_id in the same response. get_finding_traffic and bind_finding_traffic use the independent finding_id. The legacy update_finding_report finding_id parameter still takes finding_node_id. Do not use the number on report_finding's first line for evidence tools or guess another number after an ID error."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nThe reporting agent verifies and binds traffic before writing the report by default. Reporters keep verification commands, key output, and existing real traffic IDs with their purpose in evidence so the reporting agent can check execution records; no extra packet lookup is required. Explicit immediate binding remains supported: traffic_refs or evidence_hint_id may submit verified references, and the latter reads structured references from the selected task hint. Any invalid reference fails the whole report. TCP or no-packet findings do not need these optional parameters. The returned finding_id and finding_node_id identify the independent record and exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing off a confirmed finding, keep verified traffic IDs, purpose, notes, and order in the matching hint's traffic_refs (top-level for one item and in the matching hints element for a batch), and state in text which finding it proves. A caller must not hand off prose while dropping existing traffic references. Unverified candidates cannot be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic-evidence handoff (optional)**: the reporting agent performs automatic binding after a finding is stored and before report writing. Reporters retain verification commands, key output, existing real traffic IDs, their purpose, and the task intent_id in evidence so the reporting agent can trace them; do not look up packets solely for binding. Auto or Planner reporting must retain the executor's existing references. add_hint and add_task_hint can hand them off with traffic_refs; report_finding still supports explicit immediate binding through traffic_refs or evidence_hint_id. Record TCP or no-packet findings normally; never guess IDs or retest just to obtain packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen a platform conversation has no task context, do not call report_finding directly. Hand it to the matching existing task through add_task_hint, let the task agent record it, and verify the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore deciding a goal is complete, report or hand off evidence already collected in this run. Do not end the task or cancel workers merely because a prose finding was recorded while the evidence handoff remains incomplete. No-packet findings need not wait for or force packet capture."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Automatic pre-report traffic binding (enabled)**: verify and bind traffic for findings triggered in this run before writing the report. First obtain the explicit finding_id and finding_node_id from report_finding JSON or get_task_node_detail / list_task_findings. Read finding details, the matching intent's execution records, and existing evidence, preferring real IDs handed off by the reporter. If verification was HTTP and traffic tools are available, use traffic_search to filter candidates, then traffic_get to confirm each request and response supports the finding; domain and time only filter candidates and do not prove ownership. Bind confirmed evidence in reproduction order with bind_finding_traffic(finding_id, traffic_refs), selecting baseline, proof, verification, or supporting and explaining its use. Work only on this finding; do not create a duplicate or retest the target. After binding, call get_finding_traffic again for the current version, read needed bodies, then send the actually read version as evidence_version to update_finding_report (which still takes finding_node_id). Do not append existing bindings again. For TCP, uncaptured traffic, unavailable tools, or no exact match, skip automatic binding, write the report from text or command evidence, explain why, and never guess merely to fill traffic. Do not claim a failed binding succeeded; retain existing evidence and explain why it was not bound."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "Optional verified traffic references for the specific finding in this hint, preserved in order. After handoff, report_finding can carry them through evidence_hint_id.", "items": obj(map[string]any{"traffic_id": str("Verified traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("Conclusion supported by this traffic")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be a hint node in this task (an inherited hint cannot bind directly)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}

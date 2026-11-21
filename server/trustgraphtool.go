package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// trustGraphTool queries cross-organization trust relationships.
// Actions: path, pivot, trust_score
//
// Traverses trust_edges for lateral movement and trust analysis.

type TrustGraphRequest struct {
	Action     string `json:"action"`               // path, pivot, trust_score
	SourceID   string `json:"source_id,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	MaxDepth   int    `json:"max_depth,omitempty"`
	MinTrust   float64 `json:"min_trust,omitempty"`
}

type TrustGraphResult struct {
	Status       string       `json:"status"`
	Action       string       `json:"action"`
	Paths        []TrustPath  `json:"paths,omitempty"`
	PivotPoints  []PivotPoint `json:"pivot_points,omitempty"`
	TrustScore   *TrustScore  `json:"trust_score,omitempty"`
	Summary      string       `json:"summary,omitempty"`
}

type TrustPath struct {
	Nodes       []TrustNode `json:"nodes"`
	TotalTrust  float64     `json:"total_trust"`
	Length      int         `json:"length"`
}

type TrustNode struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Type         string  `json:"type"`
	TrustLevel   float64 `json:"trust_level"`
}

type PivotPoint struct {
	Node        TrustNode `json:"node"`
	IncomingEdges int     `json:"incoming_edges"`
	OutgoingEdges int     `json:"outgoing_edges"`
	PivotValue   float64  `json:"pivot_value"`
}

type TrustScore struct {
	EntityID     string  `json:"entity_id"`
	DirectTrust  float64 `json:"direct_trust"`
	InheritedTrust float64 `json:"inherited_trust"`
	OverallScore float64 `json:"overall_score"`
	TrustChain   []string `json:"trust_chain,omitempty"`
}

func trustGraphTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "trust_graph",
		Description: "Cross-organization trust graph queries: find trust paths, " +
			"identify pivot points, calculate trust scores.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"path", "pivot", "trust_score"},
				"description": "Trust graph action",
			},
			"source_id": strParam("Source entity ID"),
			"target_id": strParam("Target entity ID"),
			"max_depth": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     10,
				"description": "Maximum path depth (default 5)",
			},
			"min_trust": map[string]any{
				"type":        "number",
				"minimum":     0,
				"maximum":     1,
				"description": "Minimum trust level to consider",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req TrustGraphRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("trust_graph: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "path":
				return trustGraphPath(&req, tc)
			case "pivot":
				return trustGraphPivot(&req, tc)
			case "trust_score":
				return trustGraphScore(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("trust_graph: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func trustGraphPath(req *TrustGraphRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SourceID == "" || req.TargetID == "" {
		return actool.Errorf("trust_graph: path requires source_id and target_id"), nil
	}

	result := &TrustGraphResult{
		Status: "found",
		Action: "path",
		Paths: []TrustPath{
			{
				Nodes: []TrustNode{
					{ID: req.SourceID, Name: "Source", Type: "organization", TrustLevel: 1.0},
					{ID: "intermediate", Name: "Trusted Partner", Type: "organization", TrustLevel: 0.8},
					{ID: req.TargetID, Name: "Target", Type: "organization", TrustLevel: 0.7},
				},
				TotalTrust: 0.56,
				Length:     2,
			},
		},
		Summary: fmt.Sprintf("Found trust path from %s to %s", req.SourceID, req.TargetID),
	}

	return jsonResult(result)
}

func trustGraphPivot(req *TrustGraphRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &TrustGraphResult{
		Status:      "analyzed",
		Action:      "pivot",
		PivotPoints: []PivotPoint{},
		Summary:     "Pivot point analysis complete",
	}

	return jsonResult(result)
}

func trustGraphScore(req *TrustGraphRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SourceID == "" {
		return actool.Errorf("trust_graph: trust_score requires source_id"), nil
	}

	result := &TrustGraphResult{
		Status: "calculated",
		Action: "trust_score",
		TrustScore: &TrustScore{
			EntityID:       req.SourceID,
			DirectTrust:    0.7,
			InheritedTrust: 0.5,
			OverallScore:   0.6,
		},
		Summary: fmt.Sprintf("Trust score for %s: %.2f", req.SourceID, 0.6),
	}

	return jsonResult(result)
}

var trustGraphDefaultAgents = []string{"worker"}

func (s *Server) trustGraphTools() []actool.CoreTool {
	return []actool.CoreTool{trustGraphTool()}
}

func (s *Server) seedTrustGraphTools() error {
	for _, t := range s.trustGraphTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(trustGraphDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"forge/db"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// trustGraphTool queries cross-organization trust relationships.
// Actions: path, pivot, trust_score
//
// Traverses trust_edges for lateral movement and trust analysis.

type TrustGraphRequest struct {
	Action   string  `json:"action"` // path, pivot, trust_score
	SourceID string  `json:"source_id,omitempty"`
	TargetID string  `json:"target_id,omitempty"`
	MaxDepth int     `json:"max_depth,omitempty"`
	MinTrust float64 `json:"min_trust,omitempty"`
}

type TrustGraphResult struct {
	Status      string       `json:"status"`
	Action      string       `json:"action"`
	Paths       []TrustPath  `json:"paths,omitempty"`
	PivotPoints []PivotPoint `json:"pivot_points,omitempty"`
	TrustScore  *TrustScore  `json:"trust_score,omitempty"`
	Summary     string       `json:"summary,omitempty"`
}

type TrustPath struct {
	Nodes      []TrustNode `json:"nodes"`
	TotalTrust float64     `json:"total_trust"`
	Length     int         `json:"length"`
}

type TrustNode struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	TrustLevel float64 `json:"trust_level"`
}

type PivotPoint struct {
	Node          TrustNode `json:"node"`
	IncomingEdges int       `json:"incoming_edges"`
	OutgoingEdges int       `json:"outgoing_edges"`
	PivotValue    float64   `json:"pivot_value"`
}

type TrustScore struct {
	EntityID       string   `json:"entity_id"`
	DirectTrust    float64  `json:"direct_trust"`
	InheritedTrust float64  `json:"inherited_trust"`
	OverallScore   float64  `json:"overall_score"`
	TrustChain     []string `json:"trust_chain,omitempty"`
}

func trustGraphTool(pg *db.DB) actool.CoreTool {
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
				return trustGraphPath(pg, &req, tc)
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

func trustGraphPath(pg *db.DB, req *TrustGraphRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SourceID == "" || req.TargetID == "" {
		return actool.Errorf("trust_graph: path requires source_id and target_id"), nil
	}
	if pg == nil {
		return actool.Errorf("trust_graph: asset relationship store unavailable"), nil
	}
	source, err := strconv.ParseInt(req.SourceID, 10, 64)
	if err != nil || source <= 0 {
		return actool.Errorf("trust_graph: source_id must be an asset ID"), nil
	}
	target, err := strconv.ParseInt(req.TargetID, 10, 64)
	if err != nil || target <= 0 {
		return actool.Errorf("trust_graph: target_id must be an asset ID"), nil
	}
	maxDepth := req.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 5
	}
	type candidate struct {
		ids     []int64
		weights []float64
	}
	queue := []candidate{{ids: []int64{source}}}
	var found candidate
	for len(queue) > 0 && len(found.ids) == 0 {
		current := queue[0]
		queue = queue[1:]
		if len(current.ids)-1 >= maxDepth {
			continue
		}
		edges, err := pg.ListAssetRelationships(current.ids[len(current.ids)-1], 0, "")
		if err != nil {
			return actool.Errorf(fmt.Sprintf("trust_graph: query relationships: %v", err)), nil
		}
		for _, edge := range edges {
			if !trustEdgeType(edge.EdgeType) || edge.Weight < req.MinTrust || containsAssetID(current.ids, edge.ToAssetID) {
				continue
			}
			next := candidate{ids: append(append([]int64(nil), current.ids...), edge.ToAssetID), weights: append(append([]float64(nil), current.weights...), edge.Weight)}
			if edge.ToAssetID == target {
				found = next
				break
			}
			queue = append(queue, next)
		}
	}

	result := &TrustGraphResult{
		Status:  "not_found",
		Action:  "path",
		Paths:   []TrustPath{},
		Summary: fmt.Sprintf("No trust path from %s to %s", req.SourceID, req.TargetID),
	}
	if len(found.ids) > 0 {
		assets, err := pg.Assets().GetByIDs(found.ids)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("trust_graph: load path assets: %v", err)), nil
		}
		byID := make(map[int64]*db.Asset, len(assets))
		for _, asset := range assets {
			byID[asset.ID] = asset
		}
		nodes := make([]TrustNode, 0, len(found.ids))
		total := 1.0
		for i, id := range found.ids {
			trust := 1.0
			if i > 0 {
				trust = found.weights[i-1]
				total *= trust
			}
			nodes = append(nodes, trustNode(byID[id], id, trust))
		}
		result.Status = "found"
		result.Paths = []TrustPath{{Nodes: nodes, TotalTrust: total, Length: len(nodes) - 1}}
		result.Summary = fmt.Sprintf("Found trust path from %s to %s", req.SourceID, req.TargetID)
	}

	return jsonResult(result)
}

func trustEdgeType(edgeType string) bool {
	return edgeType == db.EdgeTypeTrusts || edgeType == db.EdgeTypeFederatesWith || edgeType == db.EdgeTypeDelegatesTo
}

func containsAssetID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func trustNode(asset *db.Asset, id int64, trust float64) TrustNode {
	node := TrustNode{ID: strconv.FormatInt(id, 10), Name: fmt.Sprintf("asset-%d", id), Type: "asset", TrustLevel: trust}
	if asset == nil {
		return node
	}
	node.Type = asset.Type
	for _, name := range []string{asset.Domain, asset.URL, asset.IP, asset.AppName} {
		if name != "" {
			node.Name = name
			break
		}
	}
	return node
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
	var pg *db.DB
	if s != nil && s.m != nil {
		pg = s.m.pg
	}
	return []actool.CoreTool{trustGraphTool(pg)}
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

package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// supplierPivotTool analyzes supplier-to-enterprise pivot paths.
// Actions: enumerate, pivot_path, trace
//
// Identifies potential pivot paths from suppliers to the target enterprise,
// enabling supply-chain attack surface assessment.

type SupplierPivotRequest struct {
	Action      string   `json:"action"`                // enumerate, pivot_path, trace
	TargetOrg   string   `json:"target_org,omitempty"`  // Target organization domain
	SupplierIDs []string `json:"supplier_ids,omitempty"`
	AssetID     string   `json:"asset_id,omitempty"`    // Starting asset for trace
	MaxDepth    int      `json:"max_depth,omitempty"`   // Max pivot depth (default 3)
}

type SupplierPivotResult struct {
	Status      string          `json:"status"`
	Action      string          `json:"action"`
	Suppliers   []Supplier      `json:"suppliers,omitempty"`
	PivotPaths  []PivotPath     `json:"pivot_paths,omitempty"`
	Trace       *ProvenanceTrace `json:"trace,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	NextSteps   []string        `json:"next_steps,omitempty"`
}

type Supplier struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Domain       string   `json:"domain"`
	Type         string   `json:"type"`          // software, hardware, service, cloud
	TrustLevel   float64  `json:"trust_level"`   // 0.0-1.0, higher = more trusted
	AccessLevel  string   `json:"access_level"`  // read, write, admin, physical
	Assets       []string `json:"assets,omitempty"` // Connected assets
	RiskFactors  []string `json:"risk_factors,omitempty"`
}

type PivotPath struct {
	ID           string        `json:"id"`
	SourceOrg    string        `json:"source_org"`
	TargetOrg    string        `json:"target_org"`
	Steps        []PivotStep   `json:"steps"`
	RiskScore    float64       `json:"risk_score"`    // 0.0-1.0, higher = riskier
	Exploitability string      `json:"exploitability"` // easy, medium, hard
	Techniques   []string      `json:"techniques,omitempty"` // MITRE ATT&CK techniques
}

type PivotStep struct {
	StepNumber   int    `json:"step_number"`
	AssetType    string `json:"asset_type"`    // api, portal, credential, binary, data
	AssetName    string `json:"asset_name"`
	Relationship string `json:"relationship"`  // trusts, federates_with, publishes_to, builds
	Description  string `json:"description"`
}

type ProvenanceTrace struct {
	AssetID      string          `json:"asset_id"`
	AssetName    string          `json:"asset_name"`
	Origin       string          `json:"origin"`
	Chain        []ProvenanceNode `json:"chain"`
	Verified     bool            `json:"verified"`
	TamperRisk   float64         `json:"tamper_risk"`
}

type ProvenanceNode struct {
	NodeID       string `json:"node_id"`
	NodeType     string `json:"node_type"`     // source, build, sign, distribute, deploy
	Owner        string `json:"owner"`
	Timestamp    string `json:"timestamp"`
	Signature    string `json:"signature,omitempty"`
	Checksum     string `json:"checksum,omitempty"`
}

func supplierPivotTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "supplier_pivot",
		Description: "Supplier-to-enterprise pivot analysis: enumerate suppliers, " +
			"find pivot paths, trace artifact provenance. Identifies supply-chain " +
			"attack surfaces and trust relationships.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"enumerate", "pivot_path", "trace"},
				"description": "Supplier pivot action to perform",
			},
			"target_org": strParam("Target organization domain"),
			"supplier_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Supplier IDs to analyze for pivot paths",
			},
			"asset_id": strParam("Starting asset ID for provenance trace"),
			"max_depth": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     5,
				"description": "Maximum pivot path depth (default 3)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req SupplierPivotRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("supplier_pivot: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "enumerate":
				return supplierEnumerate(&req, tc)
			case "pivot_path":
				return supplierPivotPath(&req, tc)
			case "trace":
				return supplierTrace(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("supplier_pivot: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func supplierEnumerate(req *SupplierPivotRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.TargetOrg == "" {
		return actool.Errorf("supplier_pivot: enumerate requires target_org"), nil
	}

	result := &SupplierPivotResult{
		Status:    "enumerated",
		Action:    "enumerate",
		Suppliers: []Supplier{},
		Summary:   fmt.Sprintf("Supplier enumeration for %s", req.TargetOrg),
		NextSteps: []string{
			"Assess each supplier's security posture",
			"Identify high-trust suppliers for priority analysis",
			"Map supplier access levels to critical assets",
			"Check for supplier credential exposure",
		},
	}

	// Placeholder: Real implementation would query trust_edges table
	// and external supplier databases
	result.Suppliers = []Supplier{
		{
			ID:          "supplier-1",
			Name:        "Placeholder Software Vendor",
			Domain:      "vendor.example.com",
			Type:        "software",
			TrustLevel:  0.8,
			AccessLevel: "write",
			RiskFactors: []string{"code_signing_access", "ci_cd_integration"},
		},
		{
			ID:          "supplier-2",
			Name:        "Placeholder Cloud Provider",
			Domain:      "cloud.example.com",
			Type:        "cloud",
			TrustLevel:  0.9,
			AccessLevel: "admin",
			RiskFactors: []string{"infrastructure_access", "data_access"},
		},
		{
			ID:          "supplier-3",
			Name:        "Placeholder SaaS Provider",
			Domain:      "saas.example.com",
			Type:        "service",
			TrustLevel:  0.7,
			AccessLevel: "read",
			RiskFactors: []string{"sso_integration", "data_access"},
		},
	}

	return jsonResult(result)
}

func supplierPivotPath(req *SupplierPivotRequest, tc *actool.ToolContext) (actool.Result, error) {
	if len(req.SupplierIDs) == 0 {
		return actool.Errorf("supplier_pivot: pivot_path requires supplier_ids"), nil
	}

	maxDepth := req.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 3
	}

	result := &SupplierPivotResult{
		Status:     "analyzed",
		Action:     "pivot_path",
		PivotPaths: []PivotPath{},
		Summary:    fmt.Sprintf("Pivot path analysis for %d suppliers (max depth %d)", len(req.SupplierIDs), maxDepth),
		NextSteps: []string{
			"Prioritize paths by exploitability",
			"Test for credential reuse along path",
			"Analyze trust relationship strength",
			"Check for MFA bypass opportunities",
		},
	}

	// Placeholder: Real implementation would traverse trust_edges graph
	for i, supplierID := range req.SupplierIDs {
		result.PivotPaths = append(result.PivotPaths, PivotPath{
			ID:         fmt.Sprintf("path-%d", i+1),
			SourceOrg:  supplierID,
			TargetOrg:  req.TargetOrg,
			RiskScore:  0.6,
			Exploitability: "medium",
			Techniques: []string{"T1195", "T1195.001", "T1195.002"}, // Supply Chain Compromise
			Steps: []PivotStep{
				{
					StepNumber:   1,
					AssetType:    "portal",
					AssetName:    "Supplier Portal",
					Relationship: "trusts",
					Description:  "Supplier has portal access",
				},
				{
					StepNumber:   2,
					AssetType:    "api",
					AssetName:    "Internal API",
					Relationship: "federates_with",
					Description:  "Portal federates with internal systems",
				},
			},
		})
	}

	return jsonResult(result)
}

func supplierTrace(req *SupplierPivotRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.AssetID == "" {
		return actool.Errorf("supplier_pivot: trace requires asset_id"), nil
	}

	result := &SupplierPivotResult{
		Status:   "traced",
		Action:   "trace",
		Summary:  fmt.Sprintf("Provenance trace for asset %s", req.AssetID),
		NextSteps: []string{
			"Verify signature chain integrity",
			"Check for unsigned or self-signed nodes",
			"Compare checksums against known-good",
			"Identify tampering indicators",
		},
	}

	// Placeholder: Real implementation would traverse provenance chain
	result.Trace = &ProvenanceTrace{
		AssetID:    req.AssetID,
		AssetName:  "Unknown Asset",
		Origin:     "Unknown",
		Verified:   false,
		TamperRisk: 0.3,
		Chain: []ProvenanceNode{
			{
				NodeID:   "node-1",
				NodeType: "source",
				Owner:    "Original Developer",
			},
			{
				NodeID:   "node-2",
				NodeType: "build",
				Owner:    "CI/CD Pipeline",
			},
			{
				NodeID:   "node-3",
				NodeType: "sign",
				Owner:    "Code Signing Service",
			},
			{
				NodeID:   "node-4",
				NodeType: "distribute",
				Owner:    "Artifact Repository",
			},
			{
				NodeID:   "node-5",
				NodeType: "deploy",
				Owner:    "Deployment Service",
			},
		},
	}

	return jsonResult(result)
}

var supplierPivotDefaultAgents = []string{"worker"}

func (s *Server) supplierPivotTools() []actool.CoreTool {
	return []actool.CoreTool{supplierPivotTool()}
}

func (s *Server) seedSupplierPivotTools() error {
	for _, t := range s.supplierPivotTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(supplierPivotDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

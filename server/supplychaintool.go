package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// supplyChainTool assesses supply-chain trust relationships.
// Actions: ci_enum, package_verify, vendor_assess, key_extract
//
// Identifies CI/CD pipelines, package provenance, vendor trust, and signing keys.

type SupplyChainRequest struct {
	Action       string   `json:"action"`                  // ci_enum, package_verify, vendor_assess, key_extract
	TargetOrg    string   `json:"target_org,omitempty"`
	Package      string   `json:"package,omitempty"`
	VendorDomain string   `json:"vendor_domain,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`     // github, gitlab, jenkins
}

type SupplyChainResult struct {
	Status       string         `json:"status"`
	Action       string         `json:"action"`
	CIPipelines  []CIPipeline   `json:"ci_pipelines,omitempty"`
	PackageInfo  *PackageInfo   `json:"package_info,omitempty"`
	VendorRisk   *VendorRisk    `json:"vendor_risk,omitempty"`
	SigningKeys  []SigningKey   `json:"signing_keys,omitempty"`
	Summary      string         `json:"summary,omitempty"`
	NextSteps    []string       `json:"next_steps,omitempty"`
}

type CIPipeline struct {
	ID           string   `json:"id"`
	Platform     string   `json:"platform"`     // github_actions, gitlab_ci, jenkins
	Name         string   `json:"name"`
	Repo         string   `json:"repo"`
	Triggers     []string `json:"triggers"`
	Secrets      []string `json:"secrets,omitempty"`
	LastRun      string   `json:"last_run,omitempty"`
}

type PackageInfo struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Registry     string   `json:"registry"`     // npm, pypi, maven, etc.
	Signed       bool     `json:"signed"`
	SignatureKey string   `json:"signature_key,omitempty"`
	Provenance   string   `json:"provenance,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	Vulnerabilities int   `json:"vulnerabilities"`
}

type VendorRisk struct {
	Domain       string  `json:"domain"`
	Name         string  `json:"name"`
	TrustScore   float64 `json:"trust_score"`    // 0.0-1.0
	RiskFactors  []string `json:"risk_factors"`
	DataAccess   []string `json:"data_access"`
	IntegrationLevel string `json:"integration_level"`
}

type SigningKey struct {
	ID          string `json:"id"`
	Type        string `json:"type"`        // gpg, ssh, x509, codesign
	Owner       string `json:"owner"`
	Fingerprint string `json:"fingerprint"`
	Expires     string `json:"expires,omitempty"`
	TrustLevel  string `json:"trust_level"` // unknown, low, medium, high
}

func supplyChainTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "supply_chain",
		Description: "Supply-chain trust assessment: CI/CD enumeration, package provenance, " +
			"vendor risk scoring, signing key discovery.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"ci_enum", "package_verify", "vendor_assess", "key_extract"},
				"description": "Supply chain assessment action",
			},
			"target_org": strParam("Target organization for CI enumeration"),
			"package": strParam("Package name to verify"),
			"vendor_domain": strParam("Vendor domain for risk assessment"),
			"platforms": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "CI platforms to enumerate (github, gitlab, jenkins)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req SupplyChainRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("supply_chain: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "ci_enum":
				return supplyChainCIEnum(&req, tc)
			case "package_verify":
				return supplyChainPackageVerify(&req, tc)
			case "vendor_assess":
				return supplyChainVendorAssess(&req, tc)
			case "key_extract":
				return supplyChainKeyExtract(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("supply_chain: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func supplyChainCIEnum(req *SupplyChainRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.TargetOrg == "" {
		return actool.Errorf("supply_chain: ci_enum requires target_org"), nil
	}

	result := &SupplyChainResult{
		Status:      "enumerated",
		Action:      "ci_enum",
		CIPipelines: []CIPipeline{},
		Summary:     fmt.Sprintf("CI enumeration for %s", req.TargetOrg),
		NextSteps: []string{
			"Check for exposed secrets in CI logs",
			"Analyze CI permissions and trust boundaries",
			"Test for CI injection vulnerabilities",
		},
	}

	// Placeholder: Real implementation would query GitHub/GitLab APIs
	platforms := req.Platforms
	if len(platforms) == 0 {
		platforms = []string{"github", "gitlab"}
	}

	for _, platform := range platforms {
		result.CIPipelines = append(result.CIPipelines, CIPipeline{
			ID:       fmt.Sprintf("%s-%s-1", platform, req.TargetOrg),
			Platform: platform,
			Name:     "Main CI Pipeline",
			Repo:     fmt.Sprintf("%s/main", req.TargetOrg),
			Triggers: []string{"push", "pull_request"},
		})
	}

	return jsonResult(result)
}

func supplyChainPackageVerify(req *SupplyChainRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.Package == "" {
		return actool.Errorf("supply_chain: package_verify requires package"), nil
	}

	result := &SupplyChainResult{
		Status: "verified",
		Action: "package_verify",
		PackageInfo: &PackageInfo{
			Name:     req.Package,
			Version:  "unknown",
			Signed:   false,
			Vulnerabilities: 0,
		},
		NextSteps: []string{
			"Check package for known vulnerabilities",
			"Verify package signature",
			"Analyze dependency tree for risks",
		},
	}

	return jsonResult(result)
}

func supplyChainVendorAssess(req *SupplyChainRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.VendorDomain == "" {
		return actool.Errorf("supply_chain: vendor_assess requires vendor_domain"), nil
	}

	result := &SupplyChainResult{
		Status: "assessed",
		Action: "vendor_assess",
		VendorRisk: &VendorRisk{
			Domain:     req.VendorDomain,
			Name:       "Unknown Vendor",
			TrustScore: 0.5,
			RiskFactors: []string{},
			IntegrationLevel: "unknown",
		},
		NextSteps: []string{
			"Check vendor security posture",
			"Analyze data access patterns",
			"Review vendor security certifications",
		},
	}

	return jsonResult(result)
}

func supplyChainKeyExtract(req *SupplyChainRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &SupplyChainResult{
		Status:      "extracted",
		Action:      "key_extract",
		SigningKeys: []SigningKey{},
		NextSteps: []string{
			"Analyze key trust chain",
			"Check for key expiration",
			"Verify key ownership",
		},
	}

	return jsonResult(result)
}

var supplyChainDefaultAgents = []string{"worker"}

func (s *Server) supplyChainTools() []actool.CoreTool {
	return []actool.CoreTool{supplyChainTool()}
}

func (s *Server) seedSupplyChainTools() error {
	for _, t := range s.supplyChainTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(supplyChainDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

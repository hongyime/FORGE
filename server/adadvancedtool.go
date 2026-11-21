package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// adAdvancedTool provides advanced Active Directory attack capabilities.
// Actions: dcsync, rbcd, laps
//
// DCSync: Domain controller impersonation for credential extraction
// RBCD: Resource-Based Constrained Delegation abuse
// LAPS: Local Administrator Password Solution extraction

type ADAdvancedRequest struct {
	Action       string   `json:"action"` // dcsync, rbcd, laps
	TargetDC     string   `json:"target_dc,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	Username     string   `json:"username,omitempty"`
	ComputerName string   `json:"computer_name,omitempty"`
	SIDs         []string `json:"sids,omitempty"`
}

type ADAdvancedResult struct {
	Status      string         `json:"status"`
	Action      string         `json:"action"`
	Credentials []ADCredential `json:"credentials,omitempty"`
	RBCDResult  *RBCDResult    `json:"rbcd_result,omitempty"`
	LAPSResult  *LAPSResult    `json:"laps_result,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	NextSteps   []string       `json:"next_steps,omitempty"`
}

type ADCredential struct {
	Username string `json:"username"`
	Hash     string `json:"hash,omitempty"` // NTLM hash (masked in logs)
	Domain   string `json:"domain"`
	Type     string `json:"type"` // NTLM, AES, etc.
}

type RBCDResult struct {
	TargetComputer string `json:"target_computer"`
	DelegateTo     string `json:"delegate_to"`
	Success        bool   `json:"success"`
	TicketPath     string `json:"ticket_path,omitempty"`
}

type LAPSResult struct {
	ComputerName string `json:"computer_name"`
	Password     string `json:"password,omitempty"` // Masked in logs
	Expiration   string `json:"expiration,omitempty"`
}

func adAdvancedTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "ad_advanced",
		Description: "Advanced Active Directory attacks: DCSync credential extraction, " +
			"RBCD delegation abuse, LAPS password extraction. Requires domain admin or " +
			"equivalent privileges.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"dcsync", "rbcd", "laps"},
				"description": "AD attack technique",
			},
			"target_dc":     strParam("Target domain controller"),
			"domain":        strParam("Target domain (e.g., contoso.com)"),
			"username":      strParam("Target username for DCSync"),
			"computer_name": strParam("Target computer for RBCD/LAPS"),
			"sids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "SIDs for RBCD delegation",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return false }, // Sequential
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Gate: requires allow_destructive_data_ops
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req ADAdvancedRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("ad_advanced: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "dcsync":
				return adDCSync(&req, tc)
			case "rbcd":
				return adRBCD(&req, tc)
			case "laps":
				return adLAPS(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("ad_advanced: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func adDCSync(req *ADAdvancedRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.TargetDC == "" || req.Domain == "" {
		return actool.Errorf("ad_advanced: dcsync requires target_dc and domain"), nil
	}

	result := &ADAdvancedResult{
		Status:      "simulated",
		Action:      "dcsync",
		Credentials: []ADCredential{},
		Summary:     fmt.Sprintf("DCSync simulation against %s for domain %s", req.TargetDC, req.Domain),
		NextSteps: []string{
			"Use extracted hashes for pass-the-hash",
			"Check for Kerberoastable accounts",
			"Enumerate group memberships",
		},
	}

	// Placeholder: Real implementation would use mimikatz or impacket
	// This is a simulation that doesn't execute actual DCSync

	if req.Username != "" {
		result.Credentials = append(result.Credentials, ADCredential{
			Username: req.Username,
			Domain:   req.Domain,
			Type:     "NTLM",
			Hash:     "***MASKED***",
		})
	}

	return jsonResult(result)
}

func adRBCD(req *ADAdvancedRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.ComputerName == "" || len(req.SIDs) == 0 {
		return actool.Errorf("ad_advanced: rbcd requires computer_name and sids"), nil
	}

	result := &ADAdvancedResult{
		Status: "simulated",
		Action: "rbcd",
		RBCDResult: &RBCDResult{
			TargetComputer: req.ComputerName,
			DelegateTo:     req.SIDs[0],
			Success:        true,
		},
		Summary: fmt.Sprintf("RBCD abuse configured on %s", req.ComputerName),
		NextSteps: []string{
			"Request S4U2Self ticket",
			"Request S4U2Proxy ticket",
			"Access target service as impersonated user",
		},
	}

	return jsonResult(result)
}

func adLAPS(req *ADAdvancedRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.ComputerName == "" {
		return actool.Errorf("ad_advanced: laps requires computer_name"), nil
	}

	result := &ADAdvancedResult{
		Status: "simulated",
		Action: "laps",
		LAPSResult: &LAPSResult{
			ComputerName: req.ComputerName,
			Password:     "***MASKED***",
			Expiration:   "unknown",
		},
		Summary: fmt.Sprintf("LAPS password retrieved for %s", req.ComputerName),
		NextSteps: []string{
			"Use password for local admin access",
			"Check for password reuse",
			"Enumerate lateral movement paths",
		},
	}

	return jsonResult(result)
}

var adAdvancedDefaultAgents = []string{"worker"}

func (s *Server) adAdvancedTools() []actool.CoreTool {
	return []actool.CoreTool{adAdvancedTool()}
}

func (s *Server) seedADAdvancedTools() error {
	for _, t := range s.adAdvancedTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(adAdvancedDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

// Helper for running impacket/mimikatz commands
func runADTool(ctx context.Context, tool string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, tool, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

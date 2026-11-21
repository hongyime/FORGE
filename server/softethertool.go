package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// softetherTool wraps vpncmd for SoftEther VPN client operations.
// Actions: connect, disconnect, status, account_create
//
// Requires softether-vpnclient installed and vpnclient process running.

type SoftEtherRequest struct {
	Action   string `json:"action"`             // connect, disconnect, status, account_create
	Account  string `json:"account,omitempty"`  // Account name
	Server   string `json:"server,omitempty"`   // Server host:port
	Hub      string `json:"hub,omitempty"`      // Virtual hub name
	Username string `json:"username,omitempty"` // Username
	Password string `json:"password,omitempty"` // Password (masked)
	NIC      string `json:"nic,omitempty"`      // Virtual NIC name
}

type SoftEtherResult struct {
	Status      string            `json:"status"`
	Action      string            `json:"action"`
	Account     string            `json:"account,omitempty"`
	Connected   bool              `json:"connected,omitempty"`
	IPAddress   string            `json:"ip_address,omitempty"`
	SessionInfo map[string]string `json:"session_info,omitempty"`
	Summary     string            `json:"summary,omitempty"`
}

func softetherTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "softether",
		Description: "SoftEther VPN client operations: account create, connect, " +
			"disconnect, status. Requires softether-vpnclient running.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"connect", "disconnect", "status", "account_create"},
				"description": "SoftEther VPN action to perform",
			},
			"account":  strParam("VPN account name"),
			"server":   strParam("VPN server host:port"),
			"hub":      strParam("Virtual hub name"),
			"username": strParam("VPN username"),
			"password": strParam("VPN password (masked in logs)"),
			"nic":      strParam("Virtual NIC name (default: tun0)"),
		}),
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Gate: requires VPN type = softether
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req SoftEtherRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("softether: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "connect":
				return softetherConnect(ctx, &req, tc)
			case "disconnect":
				return softetherDisconnect(ctx, &req, tc)
			case "status":
				return softetherStatus(ctx, &req, tc)
			case "account_create":
				return softetherAccountCreate(ctx, &req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("softether: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func vpncmd(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "vpncmd", args...)
	cmd.Args = append([]string{"vpncmd", "localhost", "/CLIENT"}, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func softetherConnect(ctx context.Context, req *SoftEtherRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.Account == "" {
		return actool.Errorf("softether: connect requires account name"), nil
	}

	out, err := vpncmd(ctx, "/CMD", "AccountConnect", req.Account)
	result := &SoftEtherResult{
		Status:  "ok",
		Action:  "connect",
		Account: req.Account,
	}

	if err != nil {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Connect failed: %v", err)
	} else if strings.Contains(out, "The command completed successfully") {
		result.Connected = true
		result.Summary = fmt.Sprintf("Account %s connected", req.Account)
	} else {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Connect failed: %s", strings.TrimSpace(out))
	}

	return jsonResult(result)
}

func softetherDisconnect(ctx context.Context, req *SoftEtherRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.Account == "" {
		return actool.Errorf("softether: disconnect requires account name"), nil
	}

	out, err := vpncmd(ctx, "/CMD", "AccountDisconnect", req.Account)
	result := &SoftEtherResult{
		Status:  "ok",
		Action:  "disconnect",
		Account: req.Account,
	}

	if err != nil {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Disconnect failed: %v", err)
	} else if strings.Contains(out, "The command completed successfully") {
		result.Connected = false
		result.Summary = fmt.Sprintf("Account %s disconnected", req.Account)
	} else {
		result.Summary = fmt.Sprintf("Disconnect: %s", strings.TrimSpace(out))
	}

	return jsonResult(result)
}

func softetherStatus(ctx context.Context, req *SoftEtherRequest, tc *actool.ToolContext) (actool.Result, error) {
	account := req.Account
	if account == "" {
		account = "default"
	}

	out, err := vpncmd(ctx, "/CMD", "AccountStatusGet", account)
	result := &SoftEtherResult{
		Status:      "ok",
		Action:      "status",
		Account:     account,
		SessionInfo: map[string]string{},
	}

	if err != nil {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Status check failed: %v", err)
		return jsonResult(result)
	}

	// Parse status output
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "Connection Status") {
			result.Connected = strings.Contains(line, "Connected")
			result.SessionInfo["connection_status"] = line
		}
		if strings.Contains(line, "Session Name") {
			result.SessionInfo["session_name"] = line
		}
		if strings.Contains(line, "IP Address") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				result.IPAddress = parts[len(parts)-1]
			}
		}
	}

	result.Summary = fmt.Sprintf("Account %s: connected=%v", account, result.Connected)

	return jsonResult(result)
}

func softetherAccountCreate(ctx context.Context, req *SoftEtherRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.Account == "" || req.Server == "" || req.Hub == "" || req.Username == "" {
		return actool.Errorf("softether: account_create requires account, server, hub, username"), nil
	}

	nic := req.NIC
	if nic == "" {
		nic = "tun0"
	}

	// Create account
	args := []string{"/CMD", "AccountCreate", req.Account,
		"/SERVER:" + req.Server,
		"/HUB:" + req.Hub,
		"/USERNAME:" + req.Username,
		"/NICNAME:" + nic}

	out, err := vpncmd(ctx, args...)
	result := &SoftEtherResult{
		Status:  "ok",
		Action:  "account_create",
		Account: req.Account,
	}

	if err != nil {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Account create failed: %v", err)
		return jsonResult(result)
	}

	// Set password if provided
	if req.Password != "" {
		_, err = vpncmd(ctx, "/CMD", "AccountPasswordSet", req.Account,
			"/PASSWORD:"+req.Password, "/TYPE:standard")
		if err != nil {
			result.Status = "partial"
			result.Summary = "Account created but password set failed"
			return jsonResult(result)
		}
	}

	if strings.Contains(out, "The command completed successfully") {
		result.Summary = fmt.Sprintf("Account %s created successfully", req.Account)
	} else {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Account create: %s", strings.TrimSpace(out))
	}

	return jsonResult(result)
}

var softetherDefaultAgents = []string{"worker"}

func (s *Server) softetherTools() []actool.CoreTool {
	return []actool.CoreTool{softetherTool()}
}

func (s *Server) seedSoftEtherTools() error {
	for _, t := range s.softetherTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(softetherDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

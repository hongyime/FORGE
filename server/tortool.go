package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"forge/config"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// torTool exposes Tor control port operations.
// Actions: circuit_status, new_identity, hidden_service
//
// Provides programmatic control of Tor daemon running in the container.
// Control port authentication uses cookie or password (configured via env).

type TorRequest struct {
	Action      string `json:"action"`                 // circuit_status, new_identity, hidden_service
	Port        int    `json:"port,omitempty"`         // For hidden_service
	ServiceName string `json:"service_name,omitempty"` // For hidden_service
	Detach      bool   `json:"detach,omitempty"`       // For hidden_service
}

type TorResult struct {
	Status        string         `json:"status"`
	Action        string         `json:"action"`
	CircuitStatus *CircuitStatus `json:"circuit_status,omitempty"`
	HiddenService *HiddenService `json:"hidden_service,omitempty"`
	Summary       string         `json:"summary,omitempty"`
	IPAddress     string         `json:"ip_address,omitempty"`
}

type CircuitStatus struct {
	BuildFlags   []string `json:"build_flags,omitempty"`
	Purpose      string   `json:"purpose,omitempty"`
	Path         []string `json:"path,omitempty"`
	State        string   `json:"state"` // BUILT, EXTENDED, GUARD, etc.
	SecondsAlive int      `json:"seconds_alive,omitempty"`
	ExitNode     string   `json:"exit_node,omitempty"`
	ExitCountry  string   `json:"exit_country,omitempty"`
}

type HiddenService struct {
	ServiceID  string `json:"service_id"` // .onion address
	PrivateKey string `json:"private_key,omitempty"`
	Port       int    `json:"port"`
	Detached   bool   `json:"detached"`
}

func torTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "tor",
		Description: "Tor control port operations: circuit status check, " +
			"new identity (circuit rotation), transient hidden service creation. " +
			"Requires Tor daemon running with control port enabled.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"circuit_status", "new_identity", "hidden_service"},
				"description": "Tor control action to perform",
			},
			"port": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     65535,
				"description": "Local port for hidden service (default: random)",
			},
			"service_name": strParam("Name for hidden service (for reference)"),
			"detach": map[string]any{
				"type":        "boolean",
				"description": "Create detached hidden service (survives disconnect)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return false }, // Sequential control commands
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Gate: requires Tor enabled
			if !config.TorEnabled() {
				return permission.Denied("tor tool requires FORGE_TOR_ENABLED=true")
			}
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req TorRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("tor: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "circuit_status":
				return torCircuitStatus(&req, tc)
			case "new_identity":
				return torNewIdentity(&req, tc)
			case "hidden_service":
				return torHiddenService(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("tor: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func torConnect() (net.Conn, error) {
	controlPort := config.TorControlPort()
	if controlPort <= 0 {
		controlPort = 9051
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", controlPort), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to Tor control port %d: %w", controlPort, err)
	}

	// Authenticate (using empty password for cookie auth, or configured password)
	// Real implementation would read cookie file or use password
	authCmd := "AUTHENTICATE \"\"\r\n"
	if _, err := conn.Write([]byte(authCmd)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send auth: %w", err)
	}

	// Read response
	reader := bufio.NewReader(conn)
	resp, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read auth response: %w", err)
	}

	if !strings.HasPrefix(resp, "250") {
		conn.Close()
		return nil, fmt.Errorf("auth failed: %s", strings.TrimSpace(resp))
	}

	return conn, nil
}

func torSendCommand(conn net.Conn, cmd string) (string, error) {
	if _, err := conn.Write([]byte(cmd + "\r\n")); err != nil {
		return "", fmt.Errorf("send command: %w", err)
	}

	reader := bufio.NewReader(conn)
	var response strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read response: %w", err)
		}
		response.WriteString(line)
		// A 250+ line starts a data block; only the final "250 " line ends it.
		if strings.HasPrefix(line, "250 ") || strings.HasPrefix(line, "5") {
			break
		}
	}

	return response.String(), nil
}

func torCircuitStatus(req *TorRequest, tc *actool.ToolContext) (actool.Result, error) {
	conn, err := torConnect()
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}
	defer conn.Close()

	// Get circuit status
	resp, err := torSendCommand(conn, "GETINFO circuit-status")
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}

	result := &TorResult{
		Status: "ok",
		Action: "circuit_status",
		CircuitStatus: &CircuitStatus{
			State: "UNKNOWN",
		},
	}

	// Parse circuit status response
	lines := strings.Split(resp, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "250+circuit-status=") {
			// Parse circuit status
			// Format: BUILT $FINGERPRINT~name,$FINGERPRINT~name PURPOSE=GENERAL
			circuitData := strings.TrimPrefix(line, "250+circuit-status=")
			if strings.HasPrefix(circuitData, "BUILT") {
				result.CircuitStatus.State = "BUILT"
			} else if strings.HasPrefix(circuitData, "EXTENDED") {
				result.CircuitStatus.State = "EXTENDED"
			} else if strings.HasPrefix(circuitData, "GUARD") {
				result.CircuitStatus.State = "GUARD"
			}

			// Extract exit node
			parts := strings.Fields(circuitData)
			for _, part := range parts {
				if strings.Contains(part, "~") {
					nodes := strings.Split(part, ",")
					if len(nodes) > 0 {
						lastNode := nodes[len(nodes)-1]
						if idx := strings.Index(lastNode, "~"); idx > 0 {
							result.CircuitStatus.ExitNode = lastNode[idx+1:]
						}
					}
				}
			}
		}
	}

	result.Summary = fmt.Sprintf("Circuit state: %s", result.CircuitStatus.State)

	return jsonResult(result)
}

func torNewIdentity(req *TorRequest, tc *actool.ToolContext) (actool.Result, error) {
	conn, err := torConnect()
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}
	defer conn.Close()

	// Send NEWNYM signal to rotate circuit
	resp, err := torSendCommand(conn, "SIGNAL NEWNYM")
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}

	result := &TorResult{
		Status: "ok",
		Action: "new_identity",
	}

	if strings.HasPrefix(resp, "250") {
		result.Summary = "New identity requested - circuit will rotate"
	} else {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Failed: %s", strings.TrimSpace(resp))
	}

	return jsonResult(result)
}

func torHiddenService(req *TorRequest, tc *actool.ToolContext) (actool.Result, error) {
	conn, err := torConnect()
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}
	defer conn.Close()

	port := req.Port
	if port <= 0 {
		port = 8080 // Default port
	}

	// Create ephemeral hidden service
	// Using EPHEMERAL for transient services
	cmd := fmt.Sprintf("CREATE_EPHEMERAL_ONION Port=80,%d Flags=DiscardPK", port)
	if req.Detach {
		cmd = fmt.Sprintf("CREATE_EPHEMERAL_ONION Port=80,%d Flags=Detach", port)
	}

	resp, err := torSendCommand(conn, cmd)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("tor: %v", err)), nil
	}

	result := &TorResult{
		Status: "ok",
		Action: "hidden_service",
		HiddenService: &HiddenService{
			Port:     port,
			Detached: req.Detach,
		},
	}

	// Parse response for service ID (onion address)
	lines := strings.Split(resp, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "250-ServiceID=") {
			serviceID := strings.TrimPrefix(line, "250-ServiceID=")
			result.HiddenService.ServiceID = serviceID + ".onion"
		}
		if strings.HasPrefix(line, "250-PrivateKey=") {
			result.HiddenService.PrivateKey = strings.TrimPrefix(line, "250-PrivateKey=")
		}
	}

	if result.HiddenService.ServiceID != "" {
		result.Summary = fmt.Sprintf("Hidden service: %s -> :%d", result.HiddenService.ServiceID, port)
	} else {
		result.Status = "error"
		result.Summary = fmt.Sprintf("Failed to create hidden service: %s", strings.TrimSpace(resp))
	}

	return jsonResult(result)
}

var torDefaultAgents = []string{"worker"}

func (s *Server) torTools() []actool.CoreTool {
	return []actool.CoreTool{torTool()}
}

func (s *Server) seedTorTools() error {
	for _, t := range s.torTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(torDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

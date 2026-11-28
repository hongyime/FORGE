package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"forge/agent"
	actool "forge/internal/norma/tool"
	"forge/server/tunnel"
)

// This file exposes the in-process relay as a worker-bound host tool. It is the
// managed replacement for the tunneling recipe's netcat pipeline: the worker
// names a local listener and a remote target, and the relay copies bytes through
// an authenticated tunnel stream. The tool is seeded worker-only like
// aws_enum/corpus_search, so ToolResolve drops it for every other agent; it is
// never globally available and has no approval gate (JWT authentication plus the
// per-task stream cap are the only controls).

const (
	tunnelToolDefaultDuration = 30 * time.Second
	tunnelToolMaxDuration     = 5 * time.Minute
	tunnelToolMaxSessionsCap  = 16
)

// tunnelToolDefaultAgents is the default per-agent binding. Only the worker
// executes new sessions mid-task; the tool must never become global.
var tunnelToolDefaultAgents = []string{"worker"}

func (s *Server) tunnelTools() []actool.CoreTool {
	return []actool.CoreTool{s.tunnelTool()}
}

func (s *Server) tunnelTool() actool.CoreTool {
	return wrTool("tunnel",
		"Managed in-process TCP/UDP relay for the current authorized task, equivalent to `tunnel listen <local> tcp|udp <host>:<port>`. Binds a local listener, opens one tunnel stream per accepted session to the remote target through the FORGE WebSocket endpoint, and copies bytes both ways until the session closes, max_sessions is reached, duration_seconds elapses, or the call is cancelled (which closes the listener and every remote stream). Requires FORGE_TUNNEL_TOKEN (operator JWT) and optionally FORGE_TUNNEL_URL (default ws://127.0.0.1:8787/api/tunnel/ws) in the server environment; the token is never returned. Returns byte/session counters only -- no payload or credential text. No external binary and no shell are used.",
		objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"listen"},
				"description": "Only 'listen' is supported.",
			},
			"listen": strParam("Local listen address as host:port (for example 127.0.0.1:11080); port 0 picks a free port reported in the result"),
			"protocol": map[string]any{
				"type":        "string",
				"enum":        []string{"tcp", "udp"},
				"description": "Stream protocol for both the local listener and the remote target (default tcp).",
			},
			"target": strParam("Remote target as host:port (for example 10.0.0.5:80); the tunnel server dials it on this task's behalf"),
			"duration_seconds": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     int(tunnelToolMaxDuration / time.Second),
				"description": fmt.Sprintf("Hard lifetime bound in seconds (default %d, max %d).", int(tunnelToolDefaultDuration/time.Second), int(tunnelToolMaxDuration/time.Second)),
			},
			"max_sessions": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     tunnelToolMaxSessionsCap,
				"description": "Stop after accepting this many sessions (default 1).",
			},
		}, "action", "listen", "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action          string `json:"action"`
				Listen          string `json:"listen"`
				Protocol        string `json:"protocol"`
				Target          string `json:"target"`
				DurationSeconds int    `json:"duration_seconds"`
				MaxSessions     int    `json:"max_sessions"`
			}
			_ = json.Unmarshal(in, &a)

			if strings.TrimSpace(a.Action) != "listen" {
				return actool.Errorf("tunnel: only the 'listen' action is supported"), nil
			}
			if _, _, err := net.SplitHostPort(strings.TrimSpace(a.Listen)); err != nil {
				return actool.Errorf("tunnel: listen must be host:port"), nil
			}
			if _, _, err := net.SplitHostPort(strings.TrimSpace(a.Target)); err != nil {
				return actool.Errorf("tunnel: target must be host:port"), nil
			}
			protocol := strings.TrimSpace(a.Protocol)
			if protocol == "" {
				protocol = "tcp"
			}
			if protocol != "tcp" && protocol != "udp" {
				return actool.Errorf("tunnel: protocol must be tcp or udp"), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("tunnel: a task context is required (tunnel streams are validated against a runnable task)"), nil
			}
			duration := time.Duration(a.DurationSeconds) * time.Second
			if a.DurationSeconds <= 0 {
				duration = tunnelToolDefaultDuration
			}
			if duration > tunnelToolMaxDuration {
				return actool.Errorf(fmt.Sprintf("tunnel: duration_seconds exceeds the %d-second bound", int(tunnelToolMaxDuration/time.Second))), nil
			}
			maxSessions := a.MaxSessions
			if maxSessions <= 0 {
				maxSessions = 1
			}
			if maxSessions > tunnelToolMaxSessionsCap {
				return actool.Errorf(fmt.Sprintf("tunnel: max_sessions exceeds the %d cap", tunnelToolMaxSessionsCap)), nil
			}

			cfg := tunnel.ClientConfigFromEnv()
			if cfg.Token == "" {
				return actool.Errorf(fmt.Sprintf("tunnel: %s is not set in the server environment", tunnel.EnvTunnelToken)), nil
			}
			cl, err := tunnel.NewConnector(cfg).Dial(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer cl.Close()

			relay := tunnel.NewRelay(cl, tunnel.RelayConfig{
				Network:     protocol,
				Listen:      strings.TrimSpace(a.Listen),
				Target:      strings.TrimSpace(a.Target),
				TaskID:      taskID,
				MaxSessions: maxSessions,
			})
			if _, err := relay.Listen(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			runCtx, cancel := context.WithTimeout(ctx, duration)
			defer cancel()
			stats, err := relay.Run(runCtx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			outcome := "session-limit"
			switch {
			case ctx.Err() != nil:
				outcome = "cancelled"
			case runCtx.Err() != nil:
				outcome = "timeout"
			}
			return jsonResult(map[string]any{
				"action":       "listen",
				"outcome":      outcome,
				"network":      stats.Network,
				"local":        stats.Local,
				"target":       stats.Target,
				"sessions":     stats.Sessions,
				"bytes_up":     stats.BytesUp,
				"bytes_down":   stats.BytesDown,
				"duration_ms":  stats.DurationMS,
				"max_sessions": maxSessions,
			})
		})
}

// seedTunnelTool seeds the tool into the tools table (first-insert only, like the
// other host tools) with the worker default binding. Re-running is a no-op, so a
// user-edited binding is never overwritten on restart.
func (s *Server) seedTunnelTool() error {
	for _, t := range s.tunnelTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(tunnelToolDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"forge/config"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// webhookExfilTool sends findings to configured webhook endpoints.
// Gated by operator consent + allow_destructive_data_ops.
// Supports rotation across multiple endpoints.

type WebhookExfilRequest struct {
	Endpoints  []string      `json:"endpoints"`
	BatchSize  int           `json:"batch_size,omitempty"`
	FindingIDs []string      `json:"finding_ids"`
	TimeoutSec int           `json:"timeout_sec,omitempty"`
}

type WebhookExfilResult struct {
	Status       string          `json:"status"`
	Sent         int             `json:"sent"`
	Failed       int             `json:"failed"`
	LastEndpoint string          `json:"last_endpoint,omitempty"`
	Errors       []string        `json:"errors,omitempty"`
	Duration     time.Duration   `json:"duration"`
}

func webhookExfilTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "webhook_exfil",
		Description: "Exfiltrate findings to configured webhook endpoints with rotation. " +
			"Gated by allow_destructive_data_ops. Sends JSON POST with finding data. " +
			"Supports multiple endpoints with fallback on failure.",
		Schema: objSchema(map[string]any{
			"endpoints": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Webhook URLs to send findings to (tried in order)",
			},
			"batch_size": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     100,
				"description": "Number of findings per POST (default 10)",
			},
			"finding_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Finding IDs to exfiltrate",
			},
			"timeout_sec": map[string]any{
				"type":        "integer",
				"minimum":     5,
				"maximum":     60,
				"description": "HTTP timeout per request (default 30)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return false }, // Sequential for exfil
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Gate: requires allow_destructive_data_ops
			if !config.AllowDestructiveDataOps() {
				return permission.Denied("webhook exfil requires allow_destructive_data_ops=true")
			}
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req WebhookExfilRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("webhook_exfil: invalid arguments: %v", err)), nil
			}
			if len(req.Endpoints) == 0 {
				return actool.Errorf("webhook_exfil: at least one endpoint required"), nil
			}
			if len(req.FindingIDs) == 0 {
				return actool.Errorf("webhook_exfil: at least one finding_id required"), nil
			}

			start := time.Now()
			batchSize := req.BatchSize
			if batchSize <= 0 {
				batchSize = 10
			}
			timeout := 30 * time.Second
			if req.TimeoutSec > 0 {
				timeout = time.Duration(req.TimeoutSec) * time.Second
			}

			result := &WebhookExfilResult{
				Status: "partial",
				Errors: []string{},
			}

			// Try each endpoint in order
			for _, endpoint := range req.Endpoints {
				client := &http.Client{Timeout: timeout}

				// Build payload
				payload := map[string]any{
					"finding_ids": req.FindingIDs,
					"batch":       batchSize,
					"sent_at":     time.Now().UTC().Format(time.RFC3339),
				}
				body, _ := json.Marshal(payload)

				httpReq, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
				if err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("create request: %v", err))
					continue
				}
				httpReq.Header.Set("Content-Type", "application/json")

				resp, err := client.Do(httpReq)
				if err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("POST %s: %v", endpoint, err))
					continue
				}
				resp.Body.Close()

				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					result.Sent = len(req.FindingIDs)
					result.Status = "sent"
					result.LastEndpoint = endpoint
					break
				}
				result.Errors = append(result.Errors, fmt.Sprintf("POST %s: status %d", endpoint, resp.StatusCode))
				result.Failed++
			}

			result.Duration = time.Since(start)
			return jsonResult(result)
		},
	})
}

var webhookExfilDefaultAgents = []string{"worker"}

func (s *Server) webhookExfilTools() []actool.CoreTool {
	return []actool.CoreTool{webhookExfilTool()}
}

func (s *Server) seedWebhookExfilTools() error {
	for _, t := range s.webhookExfilTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(webhookExfilDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"forge/config"
	"forge/db"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// webhookExfilTool sends findings to configured webhook endpoints.
// Gated by operator consent + allow_destructive_data_ops.
// Supports rotation across multiple endpoints.

type WebhookExfilRequest struct {
	Endpoints  []string `json:"endpoints"`
	BatchSize  int      `json:"batch_size,omitempty"`
	FindingIDs []string `json:"finding_ids"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
}

type WebhookExfilResult struct {
	Status       string        `json:"status"`
	Sent         int           `json:"sent"`
	Failed       int           `json:"failed"`
	LastEndpoint string        `json:"last_endpoint,omitempty"`
	Errors       []string      `json:"errors,omitempty"`
	Duration     time.Duration `json:"duration"`
}

type webhookFindingLookup func(int64) (*db.DBFinding, error)

func webhookExfilTool(lookup webhookFindingLookup) actool.CoreTool {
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

			if lookup == nil {
				return actool.Errorf("webhook_exfil: finding store unavailable"), nil
			}
			findings := make([]*db.DBFinding, 0, len(req.FindingIDs))
			for _, rawID := range req.FindingIDs {
				id, err := strconv.ParseInt(rawID, 10, 64)
				if err != nil || id <= 0 {
					return actool.Errorf(fmt.Sprintf("webhook_exfil: invalid finding_id %q", rawID)), nil
				}
				finding, err := lookup(id)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("webhook_exfil: load finding %d: %v", id, err)), nil
				}
				if finding == nil {
					return actool.Errorf(fmt.Sprintf("webhook_exfil: finding %d not found", id)), nil
				}
				findings = append(findings, finding)
			}
			validEndpoints := make([]string, 0, len(req.Endpoints))
			for _, endpoint := range req.Endpoints {
				if err := validateWebhookEndpoint(ctx, endpoint); err != nil {
					return actool.Errorf(fmt.Sprintf("webhook_exfil: unsafe endpoint %q: %v", endpoint, err)), nil
				}
				validEndpoints = append(validEndpoints, endpoint)
			}

			result := &WebhookExfilResult{
				Status: "partial",
				Errors: []string{},
			}
			client := &http.Client{
				Timeout: timeout,
				Transport: &http.Transport{
					Proxy:       nil,
					DialContext: dialWebhookEndpoint,
				},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			for start := 0; start < len(findings); start += batchSize {
				end := start + batchSize
				if end > len(findings) {
					end = len(findings)
				}
				body, _ := json.Marshal(map[string]any{
					"findings": findings[start:end],
					"sent_at":  time.Now().UTC().Format(time.RFC3339),
				})
				for offset := range validEndpoints {
					endpoint := validEndpoints[(start/batchSize+offset)%len(validEndpoints)]
					httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
					if err == nil {
						httpReq.Header.Set("Content-Type", "application/json")
						resp, doErr := client.Do(httpReq)
						if doErr == nil {
							resp.Body.Close()
							if resp.StatusCode >= 200 && resp.StatusCode < 300 {
								result.Sent += end - start
								result.LastEndpoint = endpoint
								break
							}
							err = fmt.Errorf("status %d", resp.StatusCode)
						} else {
							err = doErr
						}
					}
					result.Errors = append(result.Errors, fmt.Sprintf("POST %s: %v", endpoint, err))
				}
				if result.Sent != end {
					result.Failed += end - start
				}
			}
			if result.Sent == len(findings) {
				result.Status = "sent"
			}

			result.Duration = time.Since(start)
			return jsonResult(result)
		},
	})
}

func validateWebhookEndpoint(ctx context.Context, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("must be an http(s) URL without credentials")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return fmt.Errorf("localhost is not allowed")
	}
	if ip := net.ParseIP(host); ip != nil {
		if privateWebhookIP(ip) {
			return fmt.Errorf("private address is not allowed")
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("host did not resolve")
	}
	for _, addr := range addrs {
		if privateWebhookIP(addr.IP) {
			return fmt.Errorf("host resolves to a private address")
		}
	}
	return nil
}

func privateWebhookIP(ip net.IP) bool {
	return !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func dialWebhookEndpoint(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if privateWebhookIP(ip) {
			return nil, fmt.Errorf("private address is not allowed")
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		if !privateWebhookIP(addr.IP) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(addr.IP.String(), port))
		}
	}
	return nil, fmt.Errorf("host resolves only to private addresses")
}

var webhookExfilDefaultAgents = []string{"worker"}

func (s *Server) webhookExfilTools() []actool.CoreTool {
	var lookup webhookFindingLookup
	if s != nil && s.m != nil && s.m.pg != nil {
		lookup = s.m.pg.GetFinding
	}
	return []actool.CoreTool{webhookExfilTool(lookup)}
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

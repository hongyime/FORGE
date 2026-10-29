package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

// This file implements the worker-bound site inspection tool (todo 37,
// docs/site-inspection.md). It performs bounded HTTP GETs in Go: no shell, no
// arbitrary paths, no redirects, and a fixed declared check list.
//
// The first slice ships two checks:
//
//	sensitive-data  probe the declared backup/config/credential paths and report
//	                HTTP 200 responses with content, skipping an HTML app fallback
//	                when no declared signal matched;
//	guided          fetch the site root once and return the ordered check plan.
//
// Availability is task-bound through the existing per-agent binding: the tool
// is seeded worker-only (siteInspectDefaultAgents) and never exposed globally.
// Permissions are always Allowed (wrTool), so there is no approval gate; the
// JWT-authenticated task run is the only admission control. Results are shaped
// so the worker can record them with report_finding / record_fact and carry the
// returned provenance.

const (
	siteInspectMaxURLLen    = 2048
	siteInspectMaxBodyBytes = 64 << 10
	siteInspectRequestLimit = 5 * time.Second
	siteInspectTotalLimit   = 60 * time.Second
)

// sensitiveDataPaths is the complete declared check list for the
// sensitive-data-protection recipe. A request can never probe a path outside
// this list. The list mirrors the sensitive-file rule corpus in the reference
// (references/jiaoxunzhixing-main); it is not extended at runtime.
var sensitiveDataPaths = []string{
	".env",
	".env.bak",
	".git/config",
	".git/HEAD",
	".svn/entries",
	".htaccess",
	".htpasswd",
	"wp-config.php",
	"wp-config.php.bak",
	"config.php",
	"config.php.bak",
	"settings.py",
	"id_rsa",
	".aws/credentials",
	"phpinfo.php",
	"backup.sql",
	"www.zip",
	"index.php.bak",
}

// sensitiveDataSignals make a detected file high-confidence. A 200 response
// without any signal is still reported, at medium confidence, unless it is an
// HTML application fallback (see siteInspectHTMLLooksLikeApp).
var sensitiveDataSignals = []string{
	"begin rsa private key", "begin openssh private key", "begin private key",
	"aws_access_key_id", "db_password", "db_name", "define(",
	"phpinfo", "php version", "[core]", "root:x:0:0",
	"password", "secret", "token", "credential",
	"mysqldump", "create table", "insert into", "<?php",
}

const sensitiveDataProvenance = "site-inspect:sensitive-data-protection"

// siteInspectDefaultAgents is the default per-agent binding. Site inspection is
// a worker activity; planner/auto never see the tool.
var siteInspectDefaultAgents = []string{"worker"}

// siteInspectTools returns the site inspection host tools.
func (s *Server) siteInspectTools() []actool.CoreTool {
	return []actool.CoreTool{s.siteInspectTool()}
}

func (s *Server) siteInspectTool() actool.CoreTool {
	return wrTool("site_inspect",
		"Bounded site inspection for an authorized target. check=sensitive-data probes the fixed declared list of backup/config/credential paths ("+strings.Join(sensitiveDataPaths, ", ")+") with one HTTP GET each (no redirects, 5s per request, 64KiB body cap) and returns findings for HTTP 200 responses with content, skipping an HTML app fallback when no declared signal matched; each finding carries provenance="+sensitiveDataProvenance+". check=guided fetches the site root once and returns the ordered check plan plus a reachability baseline. Record every finding with report_finding (or record_fact for the baseline) and pass the returned provenance through; do not invent paths outside the declared list. Runs with no approval gate: the task run is the only gate.",
		objSchema(map[string]any{
			"url": map[string]any{
				"type":        "string",
				"description": "Target base URL, http or https (for example https://example.test). Only the declared paths are appended.",
			},
			"check": map[string]any{
				"type":        "string",
				"enum":        []string{"sensitive-data", "guided"},
				"default":     "sensitive-data",
				"description": "sensitive-data probes the declared sensitive paths; guided returns the baseline and ordered check plan.",
			},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL   string `json:"url"`
				Check string `json:"check"`
			}
			_ = json.Unmarshal(in, &a)
			base, err := normalizeSiteInspectBase(a.URL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			check := strings.TrimSpace(a.Check)
			if check == "" {
				check = "sensitive-data"
			}
			switch check {
			case "sensitive-data":
				return siteInspectSensitiveData(ctx, base)
			case "guided":
				return siteInspectGuided(ctx, base)
			default:
				return actool.Errorf(fmt.Sprintf("unknown site inspection check %q; allowed: sensitive-data, guided", check)), nil
			}
		})
}

// normalizeSiteInspectBase validates the base URL and strips anything that
// cannot be part of a declared-path probe.
func normalizeSiteInspectBase(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("url is required")
	}
	if len(raw) > siteInspectMaxURLLen {
		return nil, fmt.Errorf("url exceeds the %d-byte bound", siteInspectMaxURLLen)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url is not valid: %v", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("url scheme must be http or https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("url must include a host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("url must not contain credentials")
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

// siteInspectTarget joins one declared path onto the base URL's path.
func siteInspectTarget(base *url.URL, path string) string {
	ref := *base
	ref.Path = strings.TrimSuffix(base.Path, "/") + "/" + path
	return ref.String()
}

// newSiteInspectClient never follows redirects: an exposed file must answer on
// the declared path, not somewhere the target redirects to.
func newSiteInspectClient() *http.Client {
	return &http.Client{
		Timeout: siteInspectRequestLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// siteInspectGet performs one bounded GET. The body is capped at
// siteInspectMaxBodyBytes; truncated bodies still count as content present.
func siteInspectGet(ctx context.Context, client *http.Client, target string) (status int, body, contentType string, truncated bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, "", "", false, err
	}
	req.Header.Set("User-Agent", "FORGE-site-inspect/1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", false, err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, siteInspectMaxBodyBytes+1)
	b, err := io.ReadAll(limited)
	if err != nil {
		return resp.StatusCode, "", "", false, err
	}
	truncated = len(b) > siteInspectMaxBodyBytes
	if truncated {
		b = b[:siteInspectMaxBodyBytes]
	}
	contentType = resp.Header.Get("Content-Type")
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = strings.TrimSpace(contentType[:i])
	}
	return resp.StatusCode, string(b), contentType, truncated, nil
}

// siteInspectSignal reports the first declared content signal in body, if any.
func siteInspectSignal(body string) string {
	low := strings.ToLower(body)
	for _, sig := range sensitiveDataSignals {
		if strings.Contains(low, sig) {
			return sig
		}
	}
	return ""
}

// siteInspectHTMLLooksLikeApp recognises a single-page-app fallback that
// answers every path with the same HTML page at HTTP 200. Without a declared
// content signal such a response is not evidence of exposure.
func siteInspectHTMLLooksLikeApp(body string) bool {
	head := strings.ToLower(body)
	if len(head) > 2048 {
		head = head[:2048]
	}
	return strings.Contains(head, "<!doctype html") || strings.Contains(head, "<html")
}

type siteInspectFinding struct {
	Check       string `json:"check"`
	Path        string `json:"path"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Bytes       int    `json:"bytes"`
	SHA256      string `json:"sha256"`
	Truncated   bool   `json:"truncated,omitempty"`
	Signal      string `json:"signal,omitempty"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Evidence    string `json:"evidence"`
	Provenance  string `json:"provenance"`
}

func siteInspectSensitiveData(ctx context.Context, base *url.URL) (actool.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, siteInspectTotalLimit)
	defer cancel()
	client := newSiteInspectClient()
	findings := make([]siteInspectFinding, 0, len(sensitiveDataPaths))
	requests := 0
	for _, path := range sensitiveDataPaths {
		if err := ctx.Err(); err != nil {
			return actool.Errorf("site inspection cancelled: " + err.Error()), nil
		}
		target := siteInspectTarget(base, path)
		reqCtx, reqCancel := context.WithTimeout(ctx, siteInspectRequestLimit)
		status, body, contentType, truncated, err := siteInspectGet(reqCtx, client, target)
		reqCancel()
		if err != nil {
			if ctx.Err() != nil {
				return actool.Errorf("site inspection cancelled: " + ctx.Err().Error()), nil
			}
			continue // one unreachable path must not abort the declared sweep
		}
		requests++
		if status != http.StatusOK || len(body) == 0 {
			continue
		}
		signal := siteInspectSignal(body)
		if signal == "" && strings.HasPrefix(body, "PK\x03\x04") {
			signal = "zip archive"
		}
		if signal == "" && siteInspectHTMLLooksLikeApp(body) {
			continue // SPA/404 fallback, not an exposed file
		}
		confidence, severity := "medium", "medium"
		if signal != "" {
			confidence, severity = "high", "high"
		}
		digest := sha256.Sum256([]byte(body))
		findings = append(findings, siteInspectFinding{
			Check:       "sensitive-data",
			Path:        path,
			URL:         target,
			Status:      status,
			ContentType: contentType,
			Bytes:       len(body),
			SHA256:      hex.EncodeToString(digest[:]),
			Truncated:   truncated,
			Signal:      signal,
			Severity:    severity,
			Confidence:  confidence,
			Evidence:    fmt.Sprintf("GET %s -> HTTP %d, %d bytes, content-type %q, signal %q", target, status, len(body), contentType, signal),
			Provenance:  sensitiveDataProvenance,
		})
	}
	return jsonResult(map[string]any{
		"check":       "sensitive-data",
		"url":         base.String(),
		"requests":    requests,
		"declared":    len(sensitiveDataPaths),
		"findings":    findings,
		"provenance":  sensitiveDataProvenance,
		"approval":    "none",
		"record_with": []string{"report_finding", "record_fact"},
	})
}

type siteInspectGuideStep struct {
	Step  int    `json:"step"`
	Path  string `json:"path"`
	Probe string `json:"probe"`
	Why   string `json:"why"`
}

func siteInspectGuided(ctx context.Context, base *url.URL) (actool.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, siteInspectTotalLimit)
	defer cancel()
	client := newSiteInspectClient()
	root := siteInspectTarget(base, "")
	baseline := map[string]any{"url": root}
	status, body, contentType, truncated, err := siteInspectGet(ctx, client, root)
	switch {
	case err != nil && ctx.Err() != nil:
		return actool.Errorf("site inspection cancelled: " + ctx.Err().Error()), nil
	case err != nil:
		baseline["reachable"] = false
		baseline["error"] = err.Error()
	default:
		baseline["status"] = status
		baseline["bytes"] = len(body)
		baseline["content_type"] = contentType
		baseline["truncated"] = truncated
		baseline["reachable"] = status > 0
	}
	guide := make([]siteInspectGuideStep, 0, len(sensitiveDataPaths))
	for i, path := range sensitiveDataPaths {
		guide = append(guide, siteInspectGuideStep{
			Step:  i + 1,
			Path:  path,
			Probe: "GET " + siteInspectTarget(base, path),
			Why:   "A 200 response with a non-empty body exposes this file; matching content signals raise confidence to high.",
		})
	}
	return jsonResult(map[string]any{
		"check":      "guided",
		"url":        base.String(),
		"baseline":   baseline,
		"guide":      guide,
		"next_check": "sensitive-data",
		"provenance": sensitiveDataProvenance,
		"approval":   "none",
	})
}

// seedSiteInspectTools seeds the tool into the tools table (first-insert only)
// and default-binds it to the worker. Re-running is a no-op, so a user-edited
// binding is never overwritten on restart.
func (s *Server) seedSiteInspectTools() error {
	for _, t := range s.siteInspectTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(siteInspectDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

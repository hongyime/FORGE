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
	"sort"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/report"
)

const (
	httpPostureMaxURLs        = 10
	httpPostureMaxPerHost     = 5
	httpPostureDefaultPerHost = 3
	httpPostureTimeout        = 10 * time.Second
	httpPostureProbeOrigin    = "https://forge-probe.invalid"
)

type httpPostureCookie struct {
	Name     string
	Secure   bool
	HTTPOnly bool
	SameSite string
}

type httpPostureMatrix struct {
	URL                   string              `json:"url"`
	Status                int                 `json:"status"`
	Cookies               []httpPostureCookie `json:"cookies,omitempty"`
	CORSReflected         bool                `json:"cors_reflected"`
	CORSCredentials       bool                `json:"cors_credentials"`
	ClickjackingProtected bool                `json:"clickjacking_protected"`
	HSTS                  bool                `json:"hsts"`
	Issues                []string            `json:"issues,omitempty"`
	SHA256                string              `json:"sha256"`
}

var httpPostureClient = &http.Client{
	Timeout: httpPostureTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func (s *Server) httpPostureTool() actool.CoreTool {
	return wrTool("http_posture",
		"Bounded HTTP security-posture matrix over recorded endpoints: GETs each URL (canary-guarded, no redirects) once with a probe Origin and reports cookie flags (Secure/HttpOnly/SameSite), CORS reflection with credentials, clickjacking protection (X-Frame-Options / CSP frame-ancestors) and HSTS. Values are never stored: cookies are reduced to flags and the body to a sha256. At most 10 URLs and 5 requests per host; no LLM.",
		objSchema(map[string]any{
			"urls":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "recorded endpoint URLs (max 10)"},
			"max_per_host": map[string]any{"type": "integer", "minimum": 1, "maximum": httpPostureMaxPerHost, "description": "requests per host (default 3)"},
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URLs       []string `json:"urls"`
				MaxPerHost int      `json:"max_per_host"`
			}
			_ = json.Unmarshal(in, &args)
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("http_posture: a task context is required"), nil
			}
			rec, ok := s.authzDiffStore(taskID)
			if !ok {
				return actool.Errorf("http_posture: task graph unavailable"), nil
			}
			maxPerHost := args.MaxPerHost
			if maxPerHost <= 0 {
				maxPerHost = httpPostureDefaultPerHost
			}
			if maxPerHost > httpPostureMaxPerHost {
				maxPerHost = httpPostureMaxPerHost
			}
			if len(args.URLs) > httpPostureMaxURLs {
				args.URLs = args.URLs[:httpPostureMaxURLs]
			}
			guard := NewURLGuard(nil)
			perHost := map[string]int{}
			var matrix []httpPostureMatrix
			for _, rawURL := range args.URLs {
				if err := ctx.Err(); err != nil {
					return actool.Errorf("http_posture: " + err.Error()), nil
				}
				rawURL = strings.TrimSpace(rawURL)
				parsed, err := url.Parse(rawURL)
				if err != nil || parsed.Hostname() == "" {
					continue
				}
				host := strings.ToLower(parsed.Hostname())
				if perHost[host] >= maxPerHost {
					continue
				}
				if err := guard.Allow(rawURL); err != nil {
					continue
				}
				perHost[host]++
				posture, perr := fetchHTTPPosture(ctx, rawURL)
				if perr != nil {
					continue
				}
				matrix = append(matrix, posture)
			}
			payload := map[string]any{
				"summary": fmt.Sprintf("http_posture matrix for %d endpoint(s)", len(matrix)),
				"kind":    "http_posture", "matrix": matrix,
				"decision_source": "tool", "llm_calls": 0,
			}
			if _, err := rec.AddNode(db.KindFact, payload, 4, "confirmed", "http_posture", nil); err != nil {
				return actool.Errorf("http_posture: record fact: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"matrix": matrix, "hosts": len(perHost)})
		})
}

func fetchHTTPPosture(ctx context.Context, rawURL string) (httpPostureMatrix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return httpPostureMatrix{}, err
	}
	req.Header.Set("Origin", httpPostureProbeOrigin)
	resp, err := httpPostureClient.Do(req)
	if err != nil {
		return httpPostureMatrix{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return httpPostureMatrix{}, err
	}
	sum := sha256.Sum256(body)
	m := httpPostureMatrix{URL: rawURL, Status: resp.StatusCode, SHA256: hex.EncodeToString(sum[:])}
	for _, header := range resp.Header.Values("Set-Cookie") {
		cookie := httpPostureCookie{}
		for _, part := range strings.Split(header, ";") {
			part = strings.TrimSpace(part)
			lower := strings.ToLower(part)
			switch {
			case strings.HasPrefix(lower, "samesite="):
				cookie.SameSite = strings.TrimSpace(part[len("SameSite="):])
			case lower == "secure":
				cookie.Secure = true
			case lower == "httponly":
				cookie.HTTPOnly = true
			case strings.Contains(part, "=") && cookie.Name == "":
				cookie.Name = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
			}
		}
		if cookie.Name != "" {
			m.Cookies = append(m.Cookies, cookie)
			if !cookie.Secure {
				m.Issues = append(m.Issues, "cookie_missing_secure:"+cookie.Name)
			}
			if !cookie.HTTPOnly {
				m.Issues = append(m.Issues, "cookie_missing_httponly:"+cookie.Name)
			}
			if cookie.SameSite == "" {
				m.Issues = append(m.Issues, "cookie_missing_samesite:"+cookie.Name)
			}
		}
	}
	allowOrigin := resp.Header.Get("Access-Control-Allow-Origin")
	allowCreds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	if allowOrigin != "" && (allowOrigin == "*" || strings.EqualFold(allowOrigin, httpPostureProbeOrigin)) {
		m.CORSReflected = true
		m.CORSCredentials = allowCreds
		m.Issues = append(m.Issues, "cors_origin_reflected")
		if allowCreds {
			m.Issues = append(m.Issues, "cors_credentials_with_reflection")
		}
	}
	xfo := strings.TrimSpace(resp.Header.Get("X-Frame-Options"))
	csp := strings.ToLower(resp.Header.Get("Content-Security-Policy"))
	m.ClickjackingProtected = xfo != "" || strings.Contains(csp, "frame-ancestors")
	if !m.ClickjackingProtected {
		m.Issues = append(m.Issues, "clickjacking_unprotected")
	}
	m.HSTS = strings.TrimSpace(resp.Header.Get("Strict-Transport-Security")) != ""
	if !m.HSTS {
		m.Issues = append(m.Issues, "hsts_missing")
	}
	sort.Strings(m.Issues)
	return m, nil
}

func (s *Server) httpPostureTools() []actool.CoreTool { return []actool.CoreTool{s.httpPostureTool()} }

func (s *Server) seedHTTPPostureTool() error {
	t := s.httpPostureTool()
	schema, _ := json.Marshal(t.InputSchema())
	bindings, _ := json.Marshal([]string{"worker"})
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings)
}

// MaskPostureCookieValue applies the shared report masking to a cookie/token
// value before it can enter activity, evidence or facts.
func MaskPostureCookieValue(value string) string { return report.MaskSecrets(value) }

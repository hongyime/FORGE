package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

// authz_diff replays one recorded request with two credential identities and
// reports whether the responses differ (a cross-tenant/BOLA candidate).
//
// HARD SAFETY BOUNDARY: only GET/HEAD/OPTIONS are eligible. POST/PUT/DELETE/
// PATCH are never replayed; they are recorded as a skipped fact with reason
// "unsafe method excluded from authz_diff". PUT is in the never-replayed set
// because the recording proxy stores no idempotency marker.
//
// KNOWN RESIDUAL (honest scope): replaying even safe methods doubles
// side-effecting reads (hit counters, access logs). That is accepted for a
// read-differential tool.
const (
	authzDiffMaxRequests = 20
	authzDiffMaxBody     = 1 << 20
	authzDiffTimeout     = 15 * time.Second
	authzDiffSkipReason  = "unsafe method excluded from authz_diff"
)

type authzIdentity struct {
	Label   string            `json:"label"`
	Headers map[string]string `json:"headers,omitempty"`
}

type authzResponse struct {
	Status   int      `json:"status"`
	Length   int      `json:"length"`
	SHA256   string   `json:"sha256"`
	JSONKeys []string `json:"json_keys,omitempty"`
}

var authzDiffClient = &http.Client{
	Timeout: authzDiffTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var authzSafeMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

func authzDiffTool(s *Server) actool.CoreTool {
	return wrTool("authz_diff",
		"Deterministic multi-identity authorization differential: replay one recorded request once per credential identity and compare status, body length, sha256 and JSON key sets. Only GET/HEAD/OPTIONS are ever replayed; POST/PUT/DELETE/PATCH are refused and recorded as a skipped fact. Emits a differential finding (both evidences) or a negative fact. At most 20 requests per invocation; no LLM.",
		objSchema(map[string]any{
			"url":    strParam("absolute http(s) URL of the recorded request"),
			"method": strParam("HTTP method (default GET); only GET/HEAD/OPTIONS are replayed"),
			"identity_a": map[string]any{
				"type":        "object",
				"description": "first identity {label, headers}; headers may carry the recorded credential",
			},
			"identity_b": map[string]any{
				"type":        "object",
				"description": "second identity {label, headers}",
			},
		}, "url", "identity_a", "identity_b"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL       string        `json:"url"`
				Method    string        `json:"method"`
				IdentityA authzIdentity `json:"identity_a"`
				IdentityB authzIdentity `json:"identity_b"`
			}
			_ = json.Unmarshal(in, &args)
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("authz_diff: a task context is required"), nil
			}
			rec, ok := s.authzDiffStore(taskID)
			if !ok {
				return actool.Errorf("authz_diff: task graph unavailable"), nil
			}
			url := strings.TrimSpace(args.URL)
			method := strings.ToUpper(strings.TrimSpace(args.Method))
			if method == "" {
				method = "GET"
			}
			if url == "" {
				return actool.Errorf("authz_diff: url is required"), nil
			}
			if !authzSafeMethods[method] {
				_, err := rec.AddNode(db.KindFact, map[string]any{
					"summary": "authz_diff skipped unsafe method " + method,
					"kind":    "authz_diff", "status": "skipped", "reason": authzDiffSkipReason,
					"method": method, "decision_source": "tool", "llm_calls": 0,
				}, 4, "dismissed", "authz_diff", nil)
				if err != nil {
					return actool.Errorf("authz_diff: record skip: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"skipped": true, "reason": authzDiffSkipReason, "method": method})
			}
			if strings.TrimSpace(args.IdentityA.Label) == "" || strings.TrimSpace(args.IdentityB.Label) == "" {
				return actool.Errorf("authz_diff: two credential identities are required"), nil
			}
			if guard := NewURLGuard(nil); guard != nil {
				if err := guard.Allow(url); err != nil {
					return actool.Errorf("authz_diff: " + err.Error()), nil
				}
			}
			a, aerr := fetchAuthzIdentity(ctx, url, method, args.IdentityA)
			if aerr != nil {
				return actool.Errorf("authz_diff: identity A: " + aerr.Error()), nil
			}
			b, berr := fetchAuthzIdentity(ctx, url, method, args.IdentityB)
			if berr != nil {
				return actool.Errorf("authz_diff: identity B: " + berr.Error()), nil
			}
			differential := authzDifferential(a, b)
			payload := map[string]any{
				"summary": fmt.Sprintf("authz_diff %s %s differential=%v", method, url, differential),
				"kind":    "authz_diff", "url": url, "method": method,
				"identity_a": a, "identity_b": b, "differential": differential,
				"decision_source": "tool", "llm_calls": 0,
			}
			if !differential {
				payload["status"] = "negative"
				if _, err := rec.AddNode(db.KindFact, payload, 4, "confirmed", "authz_diff", nil); err != nil {
					return actool.Errorf("authz_diff: record negative fact: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"identity_a": a, "identity_b": b, "differential": false})
			}
			findingID := int64(0)
			assetIDs := s.authzDiffAssetIDs(taskID, url, method)
			if rec != nil {
				evidence, _ := json.Marshal(map[string]any{"identity_a": a, "identity_b": b, "method": method, "url": url})
				recorded, rerr := rec.RecordFinding(ctx, db.RecordFindingInput{
					TaskID: taskID, VulnClass: "authorization-differential",
					Name:     "Authorization differential between two identities",
					Severity: db.SeverityHigh,
					Summary:  fmt.Sprintf("%s %s returned different status/body/keys for %s vs %s", method, url, args.IdentityA.Label, args.IdentityB.Label),
					Evidence: string(evidence), Worker: "authz_diff",
					AssetIDs: assetIDs,
				})
				if rerr != nil {
					return actool.Errorf("authz_diff: record finding: " + rerr.Error()), nil
				}
				if recorded != nil {
					findingID = recorded.FindingID
				}
			}
			payload["status"] = "candidate"
			if findingID > 0 {
				payload["finding_id"] = findingID
			}
			if _, err := rec.AddNode(db.KindFact, payload, 5, "confirmed", "authz_diff", assetIDs); err != nil {
				return actool.Errorf("authz_diff: record differential fact: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"identity_a": a, "identity_b": b, "differential": true, "finding_id": findingID})
		})
}

func (s *Server) authzDiffStore(taskID int64) (*db.ExplorationStore, bool) {
	if s == nil || s.m == nil {
		return nil, false
	}
	t, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok || t.Store == nil {
		return nil, false
	}
	return t.Store, true
}

func (s *Server) authzDiffAssetIDs(taskID int64, rawURL, method string) []int64 {
	if s == nil || s.m == nil || s.m.Assets() == nil || taskID <= 0 {
		return nil
	}
	as := s.m.Assets()
	assets, err := as.QueryByTask(taskID, "", 100, 0)
	if err == nil {
		if ids := typedURLEndpointAssetIDs(assets, rawURL); len(ids) > 0 {
			return ids
		}
	}
	if rawURL != "" {
		if m := strings.ToUpper(strings.TrimSpace(method)); m != "" {
			if id, uerr := as.UpsertEndpoint(db.UpsertEndpointReq{
				URL: rawURL, Method: m, TaskID: taskID,
			}); uerr == nil && id > 0 {
				return []int64{id}
			}
		}
	}
	return typedReconAnchors(assets)
}

func fetchAuthzIdentity(ctx context.Context, url, method string, identity authzIdentity) (authzResponse, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return authzResponse{}, err
	}
	for name, value := range identity.Headers {
		if strings.TrimSpace(name) == "" {
			continue
		}
		req.Header.Set(name, strings.TrimSpace(value))
	}
	resp, err := authzDiffClient.Do(req)
	if err != nil {
		return authzResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, authzDiffMaxBody))
	if err != nil {
		return authzResponse{}, err
	}
	sum := sha256.Sum256(body)
	out := authzResponse{Status: resp.StatusCode, Length: len(body), SHA256: hex.EncodeToString(sum[:])}
	var doc map[string]any
	if json.Unmarshal(body, &doc) == nil {
		for key := range doc {
			out.JSONKeys = append(out.JSONKeys, key)
		}
		sort.Strings(out.JSONKeys)
	}
	return out, nil
}

func authzDifferential(a, b authzResponse) bool {
	if a.Status != b.Status || a.Length != b.Length || a.SHA256 != b.SHA256 {
		return true
	}
	if len(a.JSONKeys) != len(b.JSONKeys) {
		return true
	}
	for i := range a.JSONKeys {
		if a.JSONKeys[i] != b.JSONKeys[i] {
			return true
		}
	}
	return false
}

func (s *Server) authzDiffTool() actool.CoreTool { return authzDiffTool(s) }

func (s *Server) authzDiffTools() []actool.CoreTool {
	return []actool.CoreTool{s.authzDiffTool()}
}

func (s *Server) seedAuthzDiffTool() error {
	t := authzDiffTool(s)
	schema, _ := json.Marshal(t.InputSchema())
	bindings, _ := json.Marshal([]string{"worker"})
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings)
}

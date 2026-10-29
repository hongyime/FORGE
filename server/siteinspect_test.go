package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"forge/agent/recipes"
	"forge/db"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

func newSiteFixture(t *testing.T, exposed map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := exposed[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func siteInspectCall(t *testing.T, target, check string) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"url": target, "check": check})
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Server{}).siteInspectTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res.Flatten(), res.IsError
}

func TestSiteInspectDetectsPlantedSensitiveFileWithProvenance(t *testing.T) {
	const secret = "s3cret-value-do-not-echo"
	srv := newSiteFixture(t, map[string]string{
		"/.env": "APP_KEY=base64:AAAA\nDB_PASSWORD=" + secret + "\n",
	})
	out, isErr := siteInspectCall(t, srv.URL, "sensitive-data")
	if isErr {
		t.Fatalf("site_inspect failed: %s", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("result leaked the file body: %s", out)
	}

	var got struct {
		Check      string `json:"check"`
		Requests   int    `json:"requests"`
		Declared   int    `json:"declared"`
		Provenance string `json:"provenance"`
		Approval   string `json:"approval"`
		Findings   []struct {
			Check      string `json:"check"`
			Path       string `json:"path"`
			URL        string `json:"url"`
			Status     int    `json:"status"`
			Bytes      int    `json:"bytes"`
			SHA256     string `json:"sha256"`
			Signal     string `json:"signal"`
			Severity   string `json:"severity"`
			Confidence string `json:"confidence"`
			Provenance string `json:"provenance"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, out)
	}
	if got.Check != "sensitive-data" || got.Declared != len(sensitiveDataPaths) {
		t.Fatalf("result = %+v, want the declared sweep", got)
	}
	if got.Requests != len(sensitiveDataPaths) {
		t.Fatalf("requests = %d, want %d", got.Requests, len(sensitiveDataPaths))
	}
	if got.Provenance != sensitiveDataProvenance || got.Approval != "none" {
		t.Fatalf("provenance/approval = %q/%q", got.Provenance, got.Approval)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("findings = %d, want 1: %s", len(got.Findings), out)
	}
	f := got.Findings[0]
	if f.Check != "sensitive-data" || f.Path != ".env" || f.URL != srv.URL+"/.env" {
		t.Fatalf("finding = %+v, want the planted .env URL", f)
	}
	if f.Status != http.StatusOK || f.Bytes == 0 || len(f.SHA256) != 64 {
		t.Fatalf("finding metadata = %+v", f)
	}
	if f.Severity != "high" || f.Confidence != "high" || f.Signal == "" {
		t.Fatalf("finding confidence = %+v, want a high-confidence signal", f)
	}
	if f.Provenance != sensitiveDataProvenance {
		t.Fatalf("finding provenance = %q", f.Provenance)
	}
}

func TestSiteInspectIgnoresHTMLFallbackPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>single page app</body></html>")
	}))
	t.Cleanup(srv.Close)

	out, isErr := siteInspectCall(t, srv.URL, "sensitive-data")
	if isErr {
		t.Fatalf("site_inspect failed: %s", out)
	}
	var got struct {
		Requests int               `json:"requests"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, out)
	}
	if got.Requests != len(sensitiveDataPaths) {
		t.Fatalf("requests = %d, want %d", got.Requests, len(sensitiveDataPaths))
	}
	if len(got.Findings) != 0 {
		t.Fatalf("HTML fallback produced findings: %s", out)
	}
}

func TestSiteInspectDoesNotFollowRedirects(t *testing.T) {
	var relayed int32
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&relayed, 1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "DB_PASSWORD=hidden\n")
	}))
	t.Cleanup(relay.Close)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, relay.URL+"/.env", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	out, isErr := siteInspectCall(t, srv.URL, "sensitive-data")
	if isErr {
		t.Fatalf("site_inspect failed: %s", out)
	}
	if n := atomic.LoadInt32(&relayed); n != 0 {
		t.Fatalf("followed redirect and hit the relay %d time(s)", n)
	}
	var got struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, out)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("redirect produced findings: %s", out)
	}
}

func TestSiteInspectGuidedReturnsBaselineAndDeclaredPlan(t *testing.T) {
	srv := newSiteFixture(t, map[string]string{
		"/":            "<!DOCTYPE html><html><body>app</body></html>",
		"/.git/config": "[core]\n\trepositoryformatversion = 0\n",
	})
	out, isErr := siteInspectCall(t, srv.URL, "guided")
	if isErr {
		t.Fatalf("site_inspect guided failed: %s", out)
	}
	var got struct {
		Check    string `json:"check"`
		Baseline struct {
			Reachable bool `json:"reachable"`
			Status    int  `json:"status"`
		} `json:"baseline"`
		Guide []struct {
			Path string `json:"path"`
		} `json:"guide"`
		NextCheck string `json:"next_check"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, out)
	}
	if got.Check != "guided" || !got.Baseline.Reachable || got.Baseline.Status != http.StatusOK {
		t.Fatalf("guided baseline = %+v", got)
	}
	if len(got.Guide) != len(sensitiveDataPaths) || got.NextCheck != "sensitive-data" {
		t.Fatalf("guide = %d steps, next = %q", len(got.Guide), got.NextCheck)
	}
	for i, step := range got.Guide {
		if step.Path != sensitiveDataPaths[i] {
			t.Fatalf("guide[%d] = %q, want %q", i, step.Path, sensitiveDataPaths[i])
		}
	}
}

func TestSiteInspectStopsOnContextCancellation(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { closeOnce(block) })

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "check": "sensitive-data"})
	start := time.Now()
	res, err := (&Server{}).siteInspectTool().Call(ctx, raw, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !res.IsError {
		t.Fatalf("want a cancellation error, got %s", res.Flatten())
	}
	if elapsed > 3*time.Second {
		t.Fatalf("cancellation took %s; a 100ms context must bound the sweep", elapsed)
	}
}

func closeOnce(ch chan struct{}) {
	defer func() { recover() }()
	close(ch)
}

func TestSiteInspectRejectsBadInput(t *testing.T) {
	cases := []map[string]any{
		{"url": "ftp://example.test"},
		{"url": "http://user:pass@example.test"},
		{"url": ""},
		{"url": "https://example.test", "check": "sql-injection"},
	}
	for _, in := range cases {
		raw, _ := json.Marshal(in)
		res, err := (&Server{}).siteInspectTool().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("%v: Call: %v", in, err)
		}
		if !res.IsError {
			t.Errorf("%v accepted: %s", in, res.Flatten())
		}
	}
}

func TestSiteInspectRunsWithNoApprovalGate(t *testing.T) {
	tool := (&Server{}).siteInspectTool()
	dec := tool.CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{})
	if dec.Behavior != permission.Allow {
		t.Fatalf("permission = %v, want Allow (no approval gate)", dec.Behavior)
	}
}

func TestSiteInspectToolIsWorkerBoundByDefault(t *testing.T) {
	if len(siteInspectDefaultAgents) != 1 || siteInspectDefaultAgents[0] != "worker" {
		t.Fatalf("default agents = %v, want [worker]", siteInspectDefaultAgents)
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg}}
	prev, _ := pg.GetTool("site_inspect")
	t.Cleanup(func() {
		if prev != nil {
			_ = pg.UpsertToolForce(prev.Key, prev.Description, prev.Schema, mustJSON(prev.Agents))
		} else {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key='site_inspect'`)
		}
	})
	if prev != nil {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key='site_inspect'`)
	}
	if err := s.seedSiteInspectTools(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := s.seedSiteInspectTools(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key='site_inspect'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want 1 (SeedTool must be idempotent)", rows)
	}
	row, err := pg.GetTool("site_inspect")
	if err != nil || row == nil {
		t.Fatalf("seeded row missing: %v", err)
	}
	if len(row.Agents) != 1 || row.Agents[0] != "worker" {
		t.Fatalf("default binding = %v, want worker only", row.Agents)
	}
}

type siteInspectInvoker struct{ tool actool.CoreTool }

func (i siteInspectInvoker) Call(ctx context.Context, name string, params map[string]any) (string, error) {
	if name != "site_inspect" {
		return "", fmt.Errorf("unexpected tool %q", name)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	res, err := i.tool.Call(ctx, raw, nil)
	if err != nil {
		return res.Flatten(), err
	}
	if res.IsError {
		return res.Flatten(), fmt.Errorf("site_inspect: %s", res.Flatten())
	}
	return res.Flatten(), nil
}

func TestSensitiveDataRecipeFindsPlantedFixtureWithProvenance(t *testing.T) {
	const secret = "recipe-secret-value"
	srv := newSiteFixture(t, map[string]string{
		"/.env": "SECRET_KEY=" + secret + "\n",
	})
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "site-inspection-recipes")
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}
	var rec recipes.Recipe
	for _, r := range set.Recipes() {
		if r.ID == "sensitive-data-protection" {
			rec = r
		}
	}
	if rec.ID == "" {
		t.Fatal("recipe sensitive-data-protection not found")
	}
	res, err := recipes.RunWithTransport(context.Background(), siteInspectInvoker{tool: (&Server{}).siteInspectTool()}, nil, rec, map[string]any{"url": srv.URL})
	if err != nil {
		t.Fatalf("run recipe: %v (%+v)", err, res)
	}
	if res.Handoff || res.LLMCalls != 0 || len(res.Steps) != 1 {
		t.Fatalf("result = %+v, want one deterministic step", res)
	}
	out := res.Steps[0].Output
	if strings.Contains(out, secret) {
		t.Fatalf("recipe output leaked the file body: %s", out)
	}
	var got struct {
		Findings []struct {
			Path       string `json:"path"`
			URL        string `json:"url"`
			Provenance string `json:"provenance"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("recipe output is not JSON: %v (%s)", err, out)
	}
	if len(got.Findings) != 1 || got.Findings[0].Path != ".env" {
		t.Fatalf("findings = %+v, want the planted .env", got.Findings)
	}
	if !strings.HasPrefix(got.Findings[0].URL, srv.URL+"/") || got.Findings[0].Provenance != sensitiveDataProvenance {
		t.Fatalf("finding provenance = %+v", got.Findings[0])
	}
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"forge/db"
)

func TestPromoteDiscoveredEndpoints(t *testing.T) {
	s, m, _, _ := newTestServerWithDisposableDB(t)

	// Insert test endpoint assets
	endpoints := []string{
		"https://promoted-test.example.com/docs/whitepaper.pdf",
		"https://promoted-test.example.com/api/v1/export.json",
		"https://promoted-test.example.com/assets/logo.png",
	}

	for _, u := range endpoints {
		_, err := m.pg.Exec(`
			INSERT INTO assets (type, url, domain, root_domain, company_source)
			VALUES ('endpoint', $1, 'promoted-test.example.com', 'example.com', 'explicit')
		`, u)
		if err != nil {
			t.Fatalf("insert test endpoint %s: %v", u, err)
		}
	}

	// Priority promotion keeps actionable API routes while recording static assets
	// as skipped instead of creating no-op tasks for them.
	n, promoted, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{
		Limit:        10,
		PriorityOnly: true,
	})
	if err != nil {
		t.Fatalf("PromoteDiscoveredEndpoints failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("promoted count = %d, want 1 (endpoints: %v)", n, promoted)
	}

	// Verify the actionable endpoint was admitted as one host-level task.
	for _, target := range promoted {
		var count int
		if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal = $1`, target).Scan(&count); err != nil {
			t.Fatalf("query task for %s: %v", target, err)
		}
		if count != 1 {
			t.Fatalf("expected 1 task for %s, got %d", target, count)
		}
	}

	// 2. Second call should find 0 new priority endpoints due to deduplication
	n2, _, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{
		Limit:        10,
		PriorityOnly: true,
	})
	if err != nil {
		t.Fatalf("second PromoteDiscoveredEndpoints failed: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("second call promoted count = %d, want 0", n2)
	}

	// 3. Test HTTP handler POST /api/campaign/promote-endpoints. The remaining
	// image is static too, so it is recorded and no task is created.
	rec := httptest.NewRecorder()
	reqBody := []byte(`{"limit": 5, "priority_only": false}`)
	req := httptest.NewRequest(http.MethodPost, "/api/campaign/promote-endpoints", bytes.NewReader(reqBody))
	s.promoteEndpointsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("handler returned status %d: %s", rec.Code, rec.Body.String())
	}
	var res EndpointPromotionResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !res.OK || res.Promoted != 0 {
		t.Fatalf("handler result = %+v, want promoted=0", res)
	}
	var skipped string
	if err := m.pg.QueryRow(`SELECT extra->>'endpoint_promotion_reason' FROM assets WHERE url=$1`, endpoints[0]).Scan(&skipped); err != nil {
		t.Fatal(err)
	}
	if skipped != "static_asset" {
		t.Fatalf("pdf promotion reason=%q, want static_asset", skipped)
	}
}

func TestPromoteEndpointsCanonicalizesAndMarksOriginalAsset(t *testing.T) {
	s, m, _, _ := newTestServerWithDisposableDB(t)
	const raw = "HTTPS://PROMOTION-CANONICAL.example.com/"
	const target = "promotion-canonical.example.com"
	var assetID int64
	if err := m.pg.QueryRow(`INSERT INTO assets (type, url, domain, root_domain, company_source)
		VALUES ('endpoint', $1, 'promotion-canonical.example.com', 'example.com', 'explicit') RETURNING id`, raw).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	n, promoted, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(promoted) != 1 || promoted[0] != target {
		t.Fatalf("promotion=%d %#v, want target %q", n, promoted, target)
	}
	var source, status string
	if err := m.pg.QueryRow(`SELECT admission_source FROM tasks WHERE goal=$1`, target).Scan(&source); err != nil {
		t.Fatal(err)
	}
	if source != "endpoint" {
		t.Fatalf("admission_source=%q, want endpoint", source)
	}
	if err := m.pg.QueryRow(`SELECT extra->>'endpoint_promotion_status' FROM assets WHERE id=$1`, assetID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "promoted" {
		t.Fatalf("asset status=%q, want promoted", status)
	}
	if n, _, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{Limit: 1}); err != nil || n != 0 {
		t.Fatalf("repeat promotion=%d, %v; want 0", n, err)
	}
}

func TestPromoteEndpointsCollapsesQueryVariantsToOneHostTask(t *testing.T) {
	s, m, _, _ := newTestServerWithDisposableDB(t)
	urls := []string{
		"https://www.endpoint-query.example.com/?page=1",
		"https://www.endpoint-query.example.com/?page=2",
		"https://www.endpoint-query.example.com/api?format=json",
	}
	for _, raw := range urls {
		if _, err := m.pg.Exec(`INSERT INTO assets (type, url, domain, root_domain, company_source)
			VALUES ('endpoint', $1, 'www.endpoint-query.example.com', 'example.com', 'explicit')`, raw); err != nil {
			t.Fatal(err)
		}
	}
	n, promoted, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{Limit: len(urls)})
	if err != nil {
		t.Fatal(err)
	}
	const target = "endpoint-query.example.com"
	if n != 1 || len(promoted) != 1 || promoted[0] != target {
		t.Fatalf("promotion=%d %#v, want one %q task", n, promoted, target)
	}
	var tasks, marked int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal=$1`, target).Scan(&tasks); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM assets WHERE url=ANY($1) AND extra->>'endpoint_promotion_status'='promoted'`, urls).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if tasks != 1 || marked != len(urls) {
		t.Fatalf("tasks=%d marked=%d, want 1 and %d", tasks, marked, len(urls))
	}
	if n, _, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{Limit: len(urls)}); err != nil || n != 0 {
		t.Fatalf("repeat promotion=%d, %v; want 0", n, err)
	}
}

func TestPromoteEndpointsMarksLegacyBareGoalExisting(t *testing.T) {
	s, m, _, _ := newTestServerWithDisposableDB(t)
	const raw = "https://legacy-endpoint.example.com/"
	if _, err := m.pg.Exec(`INSERT INTO assets (type, url, domain, root_domain, company_source)
		VALUES ('endpoint', $1, 'legacy-endpoint.example.com', 'example.com', 'explicit')`, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.CreateTaskWithOptions("legacy endpoint", "legacy-endpoint.example.com", db.TaskCreateOptions{}); err != nil {
		t.Fatal(err)
	}
	n, _, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{Limit: 1})
	if err != nil || n != 0 {
		t.Fatalf("legacy promotion=%d, %v; want existing only", n, err)
	}
	var status string
	if err := m.pg.QueryRow(`SELECT extra->>'endpoint_promotion_status' FROM assets WHERE url=$1`, raw).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "existing" {
		t.Fatalf("asset status=%q, want existing", status)
	}
}

func TestEndpointReplenishmentLoopCancels(t *testing.T) {
	s, _, _, _ := newTestServerWithDisposableDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately
	done := make(chan struct{})
	go func() {
		s.endpointReplenishmentLoop(ctx)
		close(done)
	}()
	select {
	case <-done:
		// Clean exit
	case <-time.After(2 * time.Second):
		t.Fatal("endpointReplenishmentLoop did not exit promptly on canceled context")
	}
}

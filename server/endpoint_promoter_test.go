package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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

	// 1. PriorityOnly=true should promote the .pdf and .json endpoints, but not .png
	n, promoted, err := s.PromoteDiscoveredEndpoints(context.Background(), EndpointPromotionOptions{
		Limit:        10,
		PriorityOnly: true,
	})
	if err != nil {
		t.Fatalf("PromoteDiscoveredEndpoints failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("promoted count = %d, want 2 (endpoints: %v)", n, promoted)
	}

	// Verify tasks were created
	for _, u := range promoted {
		var count int
		if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal = $1`, u).Scan(&count); err != nil {
			t.Fatalf("query task for %s: %v", u, err)
		}
		if count != 1 {
			t.Fatalf("expected 1 task for %s, got %d", u, count)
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

	// 3. Test HTTP handler POST /api/campaign/promote-endpoints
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
	// The remaining .png endpoint should now be promoted when PriorityOnly=false
	if !res.OK || res.Promoted != 1 {
		t.Fatalf("handler result = %+v, want promoted=1", res)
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

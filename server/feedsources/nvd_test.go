package feedsources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func nvdFixture(t *testing.T, total int) (*httptest.Server, *int32, map[int]int) {
	t.Helper()
	var requests int32
	var mu sync.Mutex
	starts := map[int]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		size, _ := strconv.Atoi(r.URL.Query().Get("resultsPerPage"))
		if size <= 0 {
			size = 200
		}
		mu.Lock()
		starts[start]++
		mu.Unlock()
		end := start + size
		if end > total {
			end = total
		}
		vulns := []any{}
		for i := start; i < end; i++ {
			vulns = append(vulns, map[string]any{
				"cve": map[string]any{
					"id":        fmt.Sprintf("CVE-2024-%05d", i),
					"published": "2024-01-01T00:00:00.000",
					"metrics": map[string]any{
						"cvssMetricV31": []any{map[string]any{
							"cvssData": map[string]any{"baseSeverity": "HIGH"},
						}},
					},
				},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": total, "vulnerabilities": vulns})
	}))
	t.Cleanup(server.Close)
	return server, &requests, starts
}

func TestNVDFetchPaginatesAllPages(t *testing.T) {
	server, requests, starts := nvdFixture(t, 5)
	client := NewClient()
	client.MaxPages = 10
	client.PageSize = 2
	client.RateLimit = 0
	client.Sleep = func(context.Context, time.Duration) error { return nil }

	var records []Record
	fetched, err := client.FetchNVD(context.Background(), server.URL, func(r Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatalf("fetch nvd: %v", err)
	}
	if fetched != 5 || len(records) != 5 {
		t.Fatalf("fetched=%d records=%d, want all 5 across the pages", fetched, len(records))
	}
	if len(starts) != 3 || starts[0] == 0 || starts[2] == 0 || starts[4] == 0 {
		t.Fatalf("page starts = %v, want 0/2/4", starts)
	}
	if records[0].Class != ClassThreatIntel || records[0].Source != "nvd" || records[0].Severity != "HIGH" {
		t.Fatalf("record = %+v, want threat_intel/nvd/HIGH", records[0])
	}

	// The page cap stops early even when totalResults has more pages.
	capped := NewClient()
	capped.MaxPages = 2
	capped.PageSize = 2
	capped.RateLimit = 0
	capped.Sleep = func(context.Context, time.Duration) error { return nil }
	count := 0
	fetched, err = capped.FetchNVD(context.Background(), server.URL, func(Record) error {
		count++
		return nil
	})
	if err != nil || fetched != 4 || count != 4 {
		t.Fatalf("capped fetch fetched=%d count=%d err=%v, want 4 (2 pages)", fetched, count, err)
	}
	_ = requests
	t.Logf("all pages=5 capped=4 page_starts=%v", starts)
}

func TestFeedsourceTimeoutCancelsCleanly(t *testing.T) {
	var wg sync.WaitGroup
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		<-r.Context().Done()
	}))
	defer server.Close()

	client := NewClient()
	client.MaxPages = 3
	client.MaxRetries = 5
	client.RateLimit = 0
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)

	start := time.Now()
	_, err := client.FetchNVD(ctx, server.URL, func(Record) error { return nil })
	if err == nil {
		t.Fatal("cancelled fetch returned no error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled fetch took %v, want a prompt return", elapsed)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("request handler did not exit after cancellation (goroutine leak)")
	}
	t.Logf("cancel returned err=%v in %v", err, time.Since(start))
}

func TestFeedsourceRateLimitBackoff(t *testing.T) {
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"totalResults": 1,
			"vulnerabilities": []any{map[string]any{
				"cve": map[string]any{"id": "CVE-2024-99999", "published": "2024-02-02T00:00:00.000"},
			}},
		})
	}))
	defer server.Close()

	client := NewClient()
	client.MaxRetries = 3
	client.RateLimit = time.Millisecond
	var sleeps []time.Duration
	client.Sleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}

	fetched, err := client.FetchNVD(context.Background(), server.URL, func(Record) error { return nil })
	if err != nil || fetched != 1 {
		t.Fatalf("fetched=%d err=%v, want the retried page to succeed", fetched, err)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("calls = %d, want 3 (two failures + success)", got)
	}
	if len(sleeps) < 3 {
		t.Fatalf("sleeps = %v, want one rate-limit plus two backoffs", sleeps)
	}
	if sleeps[len(sleeps)-1] <= sleeps[len(sleeps)-2] {
		t.Fatalf("backoff did not grow: %v", sleeps)
	}
	t.Logf("calls=%d sleeps=%v", calls, sleeps)
}

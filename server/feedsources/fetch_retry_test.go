package feedsources

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Streaming Fetch (GTFOBins tarball, LOLBAS catalog) must self-heal transient
// failures like getJSON does: retry 5xx/network errors with bounded backoff
// instead of failing the whole sync on one attempt.
func TestFetchRetriesTransient5xx(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("payload-ok"))
	}))
	defer ts.Close()

	c := NewClient()
	c.Sleep = func(ctx context.Context, d time.Duration) error { return nil }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, err := c.Fetch(ctx, ts.URL)
	if err != nil {
		t.Fatalf("fetch after transient 5xx: %v", err)
	}
	defer body.Close()
	raw, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "payload-ok" {
		t.Fatalf("body = %q, want payload-ok", raw)
	}
	if hits.Load() != 3 {
		t.Fatalf("server hits = %d, want 3 (2 failures + success)", hits.Load())
	}
}

func TestFetchDoesNotRetry4xx(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	c := NewClient()
	c.Sleep = func(ctx context.Context, d time.Duration) error { return nil }
	if _, err := c.Fetch(context.Background(), ts.URL); err == nil {
		t.Fatal("404 fetch accepted")
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits = %d, want 1 (no retry on 4xx)", hits.Load())
	}
}

func TestFetchRetriesExhausted(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts.Close()

	c := NewClient()
	c.MaxRetries = 2
	c.Sleep = func(ctx context.Context, d time.Duration) error { return nil }
	if _, err := c.Fetch(context.Background(), ts.URL); err == nil {
		t.Fatal("persistent 503 fetch accepted")
	}
	if hits.Load() != 3 {
		t.Fatalf("server hits = %d, want 3 (initial + 2 retries)", hits.Load())
	}
}

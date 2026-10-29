package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestFetchCloudJSONDoesNotFollowRedirect(t *testing.T) {
	var landed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landed" {
			landed.Add(1)
			return
		}
		http.Redirect(w, r, "/landed", http.StatusFound)
	}))
	defer srv.Close()

	if _, err := fetchCloudJSON(context.Background(), cloudReconHTTPClient, srv.URL, 1024); err == nil {
		t.Fatal("want an error for a redirect response")
	}
	if landed.Load() != 0 {
		t.Error("fetchCloudJSON followed a redirect")
	}
}

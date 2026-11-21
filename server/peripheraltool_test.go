package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPeripheralSurfaceExistsOnlyForLivePaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/partner" {
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	if !peripheralSurfaceExists(context.Background(), peripheralURL(srv.URL, "/partner")) {
		t.Fatal("verified redirect was not returned")
	}
	if peripheralSurfaceExists(context.Background(), peripheralURL(srv.URL, "/missing")) {
		t.Fatal("missing path was returned as a peripheral surface")
	}
}

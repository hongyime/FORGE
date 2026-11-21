package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBlobProbeGateOff(t *testing.T) {
	// Flag off means the put is never called
	req := BlobProbeRequest{Container: "test-container", Provider: "aws"}
	res, err := RunBlobProbe(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "unsupported" {
		t.Errorf("status = %s, want unsupported (gate off)", res.Status)
	}
	if res.Reason == "" {
		t.Error("expected reason explaining gate")
	}
}

func TestBlobProbeHTTPSuccess(t *testing.T) {
	deleted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "PUT":
			w.WriteHeader(http.StatusCreated)
		case "HEAD":
			if deleted {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusOK)
			}
		case "DELETE":
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	res, err := runBlobProbeHTTP(context.Background(), client, srv.URL, "test-key", []byte("test-content"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "tested" {
		t.Errorf("status = %s, want tested", res.Status)
	}
	if !deleted {
		t.Error("object was not deleted")
	}
}

func TestBlobProbeHTTPDeleteFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "PUT":
			w.WriteHeader(http.StatusCreated)
		case "HEAD":
			w.WriteHeader(http.StatusOK)
		case "DELETE":
			w.WriteHeader(http.StatusInternalServerError) // Delete fails
		}
	}))
	defer srv.Close()

	client := srv.Client()
	res, err := runBlobProbeHTTP(context.Background(), client, srv.URL, "test-key", []byte("test-content"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "partial" {
		t.Errorf("status = %s, want partial (delete failed)", res.Status)
	}
	if res.ObjectKey == "" {
		t.Error("expected object key for manual cleanup")
	}
}

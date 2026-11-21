package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebshellDetectFindsEchoWebshell(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/shell.php" && r.URL.Query().Get("c") == "echo forge_probe_webshell" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("forge_probe_webshell\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res, err := webshellDetect(context.Background(), &WebshellRequest{TargetURL: srv.URL}, nil)
	if err != nil {
		t.Fatalf("webshellDetect error: %v", err)
	}
	text := res.Flatten()

	var result WebshellResult
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}

	if len(result.Detected) != 1 {
		t.Fatalf("detected count = %d, want 1", len(result.Detected))
	}
	if result.Detected[0].Type != "php" {
		t.Errorf("detected type = %s, want php", result.Detected[0].Type)
	}
	if result.Detected[0].Confidence != 0.95 {
		t.Errorf("detected confidence = %f, want 0.95", result.Detected[0].Confidence)
	}
}

func TestWebshellDetectDirectFileSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backdoor.jsp" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<%@ page import="java.io.*"%> Runtime.getRuntime().exec(cmd)`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res, err := webshellDetect(context.Background(), &WebshellRequest{TargetURL: srv.URL + "/backdoor.jsp"}, nil)
	if err != nil {
		t.Fatalf("webshellDetect error: %v", err)
	}
	text := res.Flatten()

	var result WebshellResult
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}

	if len(result.Detected) != 1 {
		t.Fatalf("detected count = %d, want 1", len(result.Detected))
	}
	if result.Detected[0].Type != "jsp" {
		t.Errorf("detected type = %s, want jsp", result.Detected[0].Type)
	}
}

func TestWebshellDetectNoWebshellsFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res, err := webshellDetect(context.Background(), &WebshellRequest{TargetURL: srv.URL}, nil)
	if err != nil {
		t.Fatalf("webshellDetect error: %v", err)
	}
	text := res.Flatten()

	var result WebshellResult
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}

	if len(result.Detected) != 0 {
		t.Fatalf("detected count = %d, want 0", len(result.Detected))
	}
}

func TestWebshellDetectRequiresTargetURL(t *testing.T) {
	res, err := webshellDetect(context.Background(), &WebshellRequest{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected error result for missing target_url")
	}
}

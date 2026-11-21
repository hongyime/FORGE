package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestWebshellDetectTLSSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
}

func TestWebshellDetectCmdParamWebshell(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cmd.jsp" && r.URL.Query().Get("cmd") == "echo forge_probe_webshell" {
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
	if result.Detected[0].Type != "jsp" {
		t.Errorf("detected type = %s, want jsp", result.Detected[0].Type)
	}
}

func TestWebshellDetectDirectScriptPathCandidates(t *testing.T) {
	var requestedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPaths = append(requestedPaths, r.URL.Path)
		if r.URL.Path == "/app/backdoor.php" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("forge_probe_webshell\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res, err := webshellDetect(context.Background(), &WebshellRequest{TargetURL: srv.URL + "/app/backdoor.php?existing=1"}, nil)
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

	// Verify that common paths probed did NOT concatenate onto the script name like /app/backdoor.php/shell.php
	for _, p := range requestedPaths {
		if strings.Contains(p, "backdoor.php/") {
			t.Errorf("found malformed path concatenated onto script: %s", p)
		}
	}
}

func TestWebshellDetectIgnoresReflectedParameter(t *testing.T) {
	// Server reflects query parameters on 404 or error page
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Error: unrecognized command: echo forge_probe_webshell\n"))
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
		t.Fatalf("detected count = %d, want 0 (reflected parameter should not be detected as execution)", len(result.Detected))
	}
}

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"forge/internal/norma/llm"
)

func TestConnectionUsesTenTokenHTTPProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if got := body["max_tokens"]; got != float64(10) {
			t.Fatalf("max_tokens = %v, want 10", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, reply, err := TestConnection(context.Background(), Config{Format: llm.FormatOpenAI, BaseURL: srv.URL, Model: "test-model", APIKey: "test-only-key"})
	if err != nil || reply != "HTTP health probe succeeded" {
		t.Fatalf("reply/err = %q/%v", reply, err)
	}
}

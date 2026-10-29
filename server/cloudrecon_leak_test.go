package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunCodeLeakSearchSkipsWithoutToken(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	report, err := runCodeLeakSearch(context.Background(), srv.Client(), srv.URL, "", "acme.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !report.Skipped {
		t.Fatal("want skipped=true when FORGE_GITHUB_TOKEN is unset")
	}
	if !strings.Contains(report.Reason, githubTokenEnv) {
		t.Errorf("reason = %q, want it to name %s", report.Reason, githubTokenEnv)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests were made without a token, want 0", hits.Load())
	}
}

func TestRunCodeLeakSearchQueriesWithToken(t *testing.T) {
	var auths []string
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		q := r.URL.Query().Get("q")
		queries = append(queries, q)
		var total int
		switch {
		case strings.Contains(q, "extension:tfstate"):
			total = 2
		case strings.Contains(q, "filename:.env"):
			total = 1
		default:
			total = 0
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_count": total,
			"items": []map[string]any{{
				"path":       "infra/" + "main.tfstate",
				"repository": map[string]any{"full_name": "acme/infra"},
			}},
		})
	}))
	defer srv.Close()

	report, err := runCodeLeakSearch(context.Background(), srv.Client(), srv.URL, "tok", "acme.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if report.Skipped {
		t.Fatal("skipped a search even though a token was present")
	}
	if len(report.Queries) != 3 {
		t.Fatalf("queries = %d, want 3", len(report.Queries))
	}
	if got := []string{report.Queries[0].Label, report.Queries[1].Label, report.Queries[2].Label}; got[0] != "tfstate" || got[1] != "env-file" || got[2] != "aws-key" {
		t.Errorf("labels = %v, want tfstate/env-file/aws-key", got)
	}
	if report.Queries[0].Total != 2 || report.Queries[0].Hits[0].Repo != "acme/infra" {
		t.Errorf("tfstate result = %+v, want total 2 with acme/infra", report.Queries[0])
	}
	for i, auth := range auths {
		if auth != "Bearer tok" {
			t.Errorf("request %d authorization = %q, want Bearer tok", i, auth)
		}
	}
	for _, q := range queries {
		if !strings.Contains(q, "acme.com") {
			t.Errorf("query %q does not scope to the target", q)
		}
	}
}

func TestRunCodeLeakSearchRecordsPerQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "filename:.env") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		_, _ = w.Write([]byte(`{"total_count":0,"items":[]}`))
	}))
	defer srv.Close()

	report, err := runCodeLeakSearch(context.Background(), srv.Client(), srv.URL, "tok", "acme.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if report.Queries[0].Error != "" || report.Queries[2].Error != "" {
		t.Errorf("unexpected errors: %+v", report.Queries)
	}
	if !strings.Contains(report.Queries[1].Error, "422") {
		t.Errorf("env query error = %q, want the status", report.Queries[1].Error)
	}
}

func TestRunCodeLeakSearchRequiresTarget(t *testing.T) {
	if _, err := runCodeLeakSearch(context.Background(), nil, "http://invalid.test", "tok", "  "); err == nil {
		t.Fatal("want an error for an empty target")
	}
}

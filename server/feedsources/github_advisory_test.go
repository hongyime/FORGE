package feedsources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchGitHubAdvisory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		var resp ghAdvisoryResponse
		if page == "1" || page == "" {
			resp = ghAdvisoryResponse{
				TotalCount: 2,
				Advisories: []ghSecurityAdvisory{
					{
						GHSAID:      "GHSA-1234-5678-90ab",
						CVEID:       "CVE-2024-3333",
						Summary:     "Critical RCE in library",
						Severity:    "critical",
						PublishedAt: "2024-05-01T12:00:00Z",
					},
					{
						GHSAID:      "GHSA-withdrawn",
						CVEID:       "CVE-2024-4444",
						Summary:     "False positive advisory",
						Severity:    "low",
						PublishedAt: "2024-05-01T13:00:00Z",
						WithdrawnAt: "2024-05-02T00:00:00Z", // Withdrawn! Must be skipped
					},
				},
			}
		} else {
			resp = ghAdvisoryResponse{
				TotalCount: 2,
				Advisories: []ghSecurityAdvisory{}, // Empty array terminates paging
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	client := NewClient()
	client.MaxPages = 5
	var records []Record
	n, err := client.FetchGitHubAdvisory(context.Background(), server.URL, func(r Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatalf("FetchGitHubAdvisory err: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 record (withdrawn advisory omitted), got %d", n)
	}
	if records[0].ExternalID != "GHSA-1234-5678-90ab" || records[0].CVE != "CVE-2024-3333" || records[0].Source != "github_advisory" {
		t.Errorf("record mismatch: %+v", records[0])
	}
}

func TestFetchGitHubAdvisoryNilSink(t *testing.T) {
	client := NewClient()
	if _, err := client.FetchGitHubAdvisory(context.Background(), "http://localhost", nil); err == nil {
		t.Error("expected error with nil sink, got nil")
	}
}

package feedsources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestFetchRapid7(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page <= 0 {
			page = 1
		}
		var resp rapid7Response
		resp.Metadata.TotalPages = 2
		if page == 1 {
			resp.Resources = []rapid7Vulnerability{
				{
					ID:       "r7-vuln-1",
					Title:    "Rapid7 Vuln 1",
					Severity: "CRITICAL",
					CVEs: []struct {
						ID string `json:"id"`
					}{{ID: "CVE-2024-1111"}},
					Published: struct {
						Date string `json:"date"`
					}{Date: "2024-02-10"},
				},
			}
		} else if page == 2 {
			resp.Resources = []rapid7Vulnerability{
				{
					ID:       "r7-vuln-2",
					Title:    "Rapid7 Vuln 2",
					Severity: "HIGH",
					CVEs: []struct {
						ID string `json:"id"`
					}{{ID: "CVE-2024-2222"}},
					Published: struct {
						Date string `json:"date"`
					}{Date: "2024-02-11"},
				},
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	client := NewClient()
	client.MaxPages = 3
	var records []Record
	n, err := client.FetchRapid7(context.Background(), server.URL, func(r Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatalf("FetchRapid7 err: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 records across 2 pages, got %d", n)
	}
	if records[0].CVE != "CVE-2024-1111" || records[0].Source != "rapid7" || records[0].Class != ClassThreatIntel {
		t.Errorf("records[0] mismatch: %+v", records[0])
	}
	if records[1].CVE != "CVE-2024-2222" || records[1].ExternalID != "r7-vuln-2" {
		t.Errorf("records[1] mismatch: %+v", records[1])
	}
}

func TestFetchRapid7NilSink(t *testing.T) {
	client := NewClient()
	if _, err := client.FetchRapid7(context.Background(), "http://localhost", nil); err == nil {
		t.Error("expected error with nil sink, got nil")
	}
}

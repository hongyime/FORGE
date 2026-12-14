package feedsources

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The live EPSS file opens with a one-field "#model_version:..." comment
// line; parsing must skip it, not die on the field-count mismatch.
func TestFetchEPSS_SkipsModelVersionComment(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte("#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z\ncve,epss,percentile\nCVE-2024-1234,0.5,0.9\nCVE-2024-5678,0.25,0.8\n"))
	_ = gz.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	defer ts.Close()

	var got []Record
	n, err := NewClient().FetchEPSS(context.Background(), ts.URL, func(r Record) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatalf("FetchEPSS: %v", err)
	}
	if n != 2 || len(got) != 2 || got[0].CVE != "CVE-2024-1234" || got[0].EPSS != 0.5 {
		t.Fatalf("n=%d got=%+v", n, got)
	}
}

// MaxRecords=0 must read the whole file (production EPSS ingest), with no
// 5000-row truncation.
func TestFetchEPSS_Unlimited(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	for i := 0; i < 6000; i++ {
		fmt.Fprintf(gz, "CVE-2024-%04d,0.5,0.5\n", i)
	}
	_ = gz.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	defer ts.Close()

	client := NewClient()
	client.MaxRecords = 0
	client.RateLimit = 0
	n, err := client.FetchEPSS(context.Background(), ts.URL, func(Record) error { return nil })
	if err != nil {
		t.Fatalf("FetchEPSS unlimited: %v", err)
	}
	if n != 6000 {
		t.Fatalf("n=%d want 6000 (unlimited)", n)
	}

	client.MaxRecords = 10
	n, err = client.FetchEPSS(context.Background(), ts.URL, func(Record) error { return nil })
	if err != nil || n != 10 {
		t.Fatalf("bounded n=%d err=%v want 10", n, err)
	}
}

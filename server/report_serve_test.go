package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func TestGetReportPrefersStoredArtifact(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	dir := filepath.Join(s.m.dir, "tasks", task.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stored := "# Stored deterministic report\n\n- **Verdict**: MET\n- **Findings**: 2\n"
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	storedHTML := "<!DOCTYPE html><html><body><h1>Stored report</h1></body></html>\n"
	if err := os.WriteFile(filepath.Join(dir, "report.html"), []byte(storedHTML), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.getReport(rec, httptest.NewRequest("GET", "/api/report?task="+task.ID, nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != stored {
		t.Fatalf("markdown body = %q, want the stored artifact %q", got, stored)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("markdown content-type = %q", ct)
	}

	htmlRec := httptest.NewRecorder()
	s.getReport(htmlRec, httptest.NewRequest("GET", "/api/report?task="+task.ID+"&format=html", nil))
	if htmlRec.Code != 200 || htmlRec.Body.String() != storedHTML {
		t.Fatalf("html body = %q, want the stored html artifact", htmlRec.Body.String())
	}
	if ct := htmlRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("html content-type = %q", ct)
	}

	// A stored artifact is masked at the boundary even though the writer already
	// masked it.
	secret := "SuperSecretValue12345"
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte("# stored\n\npassword="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	masked := httptest.NewRecorder()
	s.getReport(masked, httptest.NewRequest("GET", "/api/report?task="+task.ID, nil))
	if strings.Contains(masked.Body.String(), secret) {
		t.Fatalf("stored artifact leaked the plaintext secret: %s", masked.Body.String())
	}
	t.Logf("stored markdown + html preferred; masked body=%q", masked.Body.String())
}

func TestGetReportFallbackLegacy(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	const secret = "LegacySecretValue98765"
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "xss", "name": "Legacy finding title", "severity": "high",
		"summary": "Reflected payload with password=" + secret,
	}, 4, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.getReport(rec, httptest.NewRequest("GET", "/api/report?task="+task.ID, nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "Legacy finding title") {
		t.Fatalf("legacy markdown body = %q, want the finding title", body)
	}
	if !strings.Contains(body, "Penetration Test Report") {
		t.Fatalf("legacy markdown body missing the report heading: %q", body)
	}
	if strings.Contains(body, secret) {
		t.Fatal("legacy markdown leaked the plaintext secret")
	}

	htmlRec := httptest.NewRecorder()
	s.getReport(htmlRec, httptest.NewRequest("GET", "/api/report?task="+task.ID+"&format=html", nil))
	if htmlRec.Code != 200 || !strings.HasPrefix(htmlRec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("legacy html status=%d content-type=%q", htmlRec.Code, htmlRec.Header().Get("Content-Type"))
	}
	if !strings.Contains(htmlRec.Body.String(), "Legacy finding title") || strings.Contains(htmlRec.Body.String(), secret) {
		t.Fatalf("legacy html body = %q", htmlRec.Body.String())
	}
	t.Logf("legacy fallback markdown bytes=%d html bytes=%d", len(body), htmlRec.Body.Len())
}

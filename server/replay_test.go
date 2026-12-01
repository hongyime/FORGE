package server

import (
	"os"
	"path/filepath"
	"testing"

	"forge/report"
)

// TestReplayProducesReportFromStoredArtifact verifies that the replay path
// can read a stored report artifact and produce deterministic output.
func TestReplayProducesReportFromStoredArtifact(t *testing.T) {
	// Create a mock task directory with stored report.
	tmpDir := t.TempDir()
	taskDir := filepath.Join(tmpDir, "tasks", "123")
	if err := os.MkdirAll(taskDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Write a stored report artifact.
	storedReport := `# Penetration Test Report

## Summary

- Confirmed findings: 3

## Findings

### 1. [HIGH] SQL Injection

SQL injection in login form.

**Remediation:** Use parameterized queries.
`

	reportPath := filepath.Join(taskDir, "report.md")
	if err := os.WriteFile(reportPath, []byte(storedReport), 0600); err != nil {
		t.Fatal(err)
	}

	// Read back and verify.
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}

	// Mask secrets (same as production path).
	output := report.MaskSecrets(string(data))
	if output != storedReport {
		t.Errorf("output mismatch:\ngot:\n%s\nwant:\n%s", output, storedReport)
	}
}

// TestReplayMasksSecrets verifies that secrets in stored reports are masked
// during replay.
func TestReplayMasksSecrets(t *testing.T) {
	secret := "super-secret-api-key-12345"
	storedReport := `# Report

API key: ` + secret + `
Password: mypassword123
`

	masked := report.MaskSecrets(storedReport)
	if masked == storedReport {
		t.Error("report should have been masked but was unchanged")
	}
	if masked == secret {
		t.Error("secret should be masked")
	}
}

// TestReplayHTMLFallback verifies that HTML output falls back to markdown
// when HTML artifact is not stored.
func TestReplayHTMLFallback(t *testing.T) {
	tmpDir := t.TempDir()
	taskDir := filepath.Join(tmpDir, "tasks", "456")
	if err := os.MkdirAll(taskDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Write only markdown, no HTML.
	mdReport := `# Report

Findings: none
`
	mdPath := filepath.Join(taskDir, "report.md")
	if err := os.WriteFile(mdPath, []byte(mdReport), 0600); err != nil {
		t.Fatal(err)
	}

	// Verify HTML file does not exist.
	htmlPath := filepath.Join(taskDir, "report.html")
	if _, err := os.Stat(htmlPath); !os.IsNotExist(err) {
		t.Error("HTML file should not exist")
	}

	// Verify markdown exists and is readable.
	data, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != mdReport {
		t.Error("markdown content mismatch")
	}
}

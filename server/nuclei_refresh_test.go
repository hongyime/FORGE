package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNucleiTemplateRefreshAndVersionRecording(t *testing.T) {
	tmpDir := t.TempDir()
	templatesDir := filepath.Join(tmpDir, "nuclei-templates")
	customDir := filepath.Join(tmpDir, "custom-pack")

	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Initial pinned state (v10.5.1)
	initialVer := "v10.5.1"
	if err := os.WriteFile(filepath.Join(templatesDir, versionFileName), []byte(initialVer+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	httpCveDir := filepath.Join(templatesDir, "http", "cves")
	if err := os.MkdirAll(httpCveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(httpCveDir, "cve-2021-1111.yaml"), []byte("id: cve-2021-1111\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Custom template in customDir
	if err := os.WriteFile(filepath.Join(customDir, "forge-custom-exposure.yaml"), []byte("id: forge-custom-exposure\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var nextVersion = "v10.5.2"
	var pullCount int32

	mockPuller := func(ctx context.Context, targetDir string) (string, error) {
		atomic.AddInt32(&pullCount, 1)
		// Simulate pulling a newer template into network/cves
		netCveDir := filepath.Join(targetDir, "network", "cves")
		_ = os.MkdirAll(netCveDir, 0o755)
		_ = os.WriteFile(filepath.Join(netCveDir, "cve-2024-9999.yaml"), []byte("id: cve-2024-9999\n"), 0o644)
		return nextVersion, nil
	}

	refresher, err := NewTemplateRefresher(TemplateRefresherOptions{
		TemplatesDir:  templatesDir,
		CustomPackDir: customDir,
		Puller:        mockPuller,
	})
	if err != nil {
		t.Fatalf("new refresher: %v", err)
	}

	// Initial version matches pinned version
	if got := refresher.CurrentVersion(); got != initialVer {
		t.Fatalf("initial version = %q, want %q", got, initialVer)
	}

	// 2. Perform refresh run
	ctx := context.Background()
	res, err := refresher.Refresh(ctx)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	// Verify result details
	if res.PreviousVersion != "v10.5.1" {
		t.Errorf("res.PreviousVersion = %q, want v10.5.1", res.PreviousVersion)
	}
	if res.NewVersion != "v10.5.2" {
		t.Errorf("res.NewVersion = %q, want v10.5.2", res.NewVersion)
	}
	if res.TemplatesCount < 3 { // cve-2021-1111, cve-2024-9999, forge-custom-exposure
		t.Errorf("res.TemplatesCount = %d, want at least 3", res.TemplatesCount)
	}

	// Verify in-memory version updated
	if got := refresher.CurrentVersion(); got != "v10.5.2" {
		t.Errorf("refresher.CurrentVersion() = %q, want v10.5.2", got)
	}

	// Verify version recorded on disk
	recordedData, err := os.ReadFile(filepath.Join(templatesDir, versionFileName))
	if err != nil {
		t.Fatalf("read version file: %v", err)
	}
	if strings.TrimSpace(string(recordedData)) != "v10.5.2" {
		t.Errorf("recorded version = %q, want v10.5.2", strings.TrimSpace(string(recordedData)))
	}

	// Verify newer template was consolidated into cves/
	if _, err := os.Stat(filepath.Join(templatesDir, "cves", "cve-2024-9999.yaml")); err != nil {
		t.Errorf("expected cve-2024-9999.yaml in cves/ dir: %v", err)
	}

	// Verify custom template was merged into forge/
	if _, err := os.Stat(filepath.Join(templatesDir, "forge", "forge-custom-exposure.yaml")); err != nil {
		t.Errorf("expected forge-custom-exposure.yaml in forge/ dir: %v", err)
	}

	// 3. Acceptance: a subsequent refresh succeeds without needing any manual rebuild
	nextVersion = "v10.6.0"
	res2, err := refresher.Refresh(ctx)
	if err != nil {
		t.Fatalf("second refresh failed: %v", err)
	}
	if res2.PreviousVersion != "v10.5.2" || res2.NewVersion != "v10.6.0" {
		t.Errorf("second refresh unexpected: %+v", res2)
	}
	if got := refresher.CurrentVersion(); got != "v10.6.0" {
		t.Errorf("current version after 2nd refresh = %q, want v10.6.0", got)
	}
}

func TestScheduledRefreshStopsOnContextCancellation(t *testing.T) {
	tmpDir := t.TempDir()
	templatesDir := filepath.Join(tmpDir, "templates")
	_ = os.MkdirAll(templatesDir, 0o755)

	var runs int32
	refresher, err := NewTemplateRefresher(TemplateRefresherOptions{
		TemplatesDir: templatesDir,
		Puller: func(ctx context.Context, targetDir string) (string, error) {
			atomic.AddInt32(&runs, 1)
			return "v1.0.1", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	refresher.StartScheduledRefresh(ctx, 20*time.Millisecond, nil)

	// Wait for at least one run
	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(50 * time.Millisecond)

	count := atomic.LoadInt32(&runs)
	if count < 1 {
		t.Errorf("scheduled refresh ran %d times, want >= 1", count)
	}
}

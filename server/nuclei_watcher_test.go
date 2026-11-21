package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNucleiWatcherExtractCVEID(t *testing.T) {
	w := &NucleiWatcher{}

	tests := []struct {
		filename string
		want     string
	}{
		{"CVE-2024-1234.yaml", "CVE-2024-1234"},
		{"cve-2024-12345.yaml", "CVE-2024-12345"},
		{"CVE-2023-21768.yml", "CVE-2023-21768"},
		{"not-a-cve.yaml", ""},
		{"CVE-2024.yaml", ""}, // missing number
		{"random.txt", ""},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			got := w.extractCVEID(tt.filename)
			if got != tt.want {
				t.Errorf("extractCVEID(%q) = %q, want %q", tt.filename, got, tt.want)
			}
		})
	}
}

func TestNucleiWatcherConfigDefaults(t *testing.T) {
	cfg := NucleiWatcherConfig{
		NucleiDir:  "/tmp/nuclei",
		RecipesDir: "/tmp/recipes",
	}

	w := NewNucleiWatcher(cfg)

	if w.interval != time.Hour {
		t.Errorf("default interval = %v, want 1h", w.interval)
	}
	if w.dryRun {
		t.Error("dry_run should default to false")
	}
}

func TestNucleiWatcherSetDryRun(t *testing.T) {
	w := &NucleiWatcher{
		seenCVEs:  make(map[string]bool),
		generator: &RecipeGenerator{},
	}

	w.SetDryRun(true)
	if !w.dryRun {
		t.Error("SetDryRun(true) failed")
	}

	w.SetDryRun(false)
	if w.dryRun {
		t.Error("SetDryRun(false) failed")
	}
}

func TestNucleiWatcherStats(t *testing.T) {
	w := &NucleiWatcher{
		nucleiDir:  "/path/to/nuclei",
		recipesDir: "/path/to/recipes",
		interval:   30 * time.Minute,
		dryRun:     true,
		running:    true,
		seenCVEs:   map[string]bool{"CVE-2024-0001": true, "CVE-2024-0002": true},
	}

	stats := w.Stats()

	if stats["running"] != true {
		t.Error("stats[running] should be true")
	}
	if stats["cves_seen"] != 2 {
		t.Errorf("stats[cves_seen] = %v, want 2", stats["cves_seen"])
	}
	if stats["dry_run"] != true {
		t.Error("stats[dry_run] should be true")
	}
}

func TestNucleiWatcherLoadSeenCVEs(t *testing.T) {
	// Create temp recipes directory
	tmpDir, err := os.MkdirTemp("", "recipes-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Create test recipe files
	testFiles := []string{
		"cve-2024-0001.yaml",
		"cve-2024-0002.yaml",
		"other-recipe.yaml", // not a CVE
	}
	for _, f := range testFiles {
		if err := os.WriteFile(filepath.Join(tmpDir, f), []byte("# test"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	w := &NucleiWatcher{
		recipesDir: tmpDir,
		seenCVEs:   make(map[string]bool),
	}

	if err := w.LoadSeenCVEs(context.Background()); err != nil {
		t.Fatalf("LoadSeenCVEs: %v", err)
	}

	// Should have loaded 2 CVEs (extractCVEID normalizes to uppercase)
	if len(w.seenCVEs) != 2 {
		t.Errorf("loaded %d CVEs, want 2", len(w.seenCVEs))
	}

	if !w.seenCVEs["CVE-2024-0001"] {
		t.Error("CVE-2024-0001 not loaded")
	}
	if !w.seenCVEs["CVE-2024-0002"] {
		t.Error("CVE-2024-0002 not loaded")
	}
}

func TestNucleiWatcherScanTemplatesTracksNewCVEs(t *testing.T) {
	templates := t.TempDir()
	cveDir := filepath.Join(templates, "http", "cves", "2024")
	if err := os.MkdirAll(cveDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cveDir, "CVE-2024-1111.yaml"), []byte("id: test"), 0644); err != nil {
		t.Fatal(err)
	}
	w := NewNucleiWatcher(NucleiWatcherConfig{NucleiDir: templates, DryRun: true})
	first, err := w.ScanTemplates(context.Background())
	if err != nil || len(first) != 1 || first[0] != "CVE-2024-1111" {
		t.Fatalf("first scan = %v, %v", first, err)
	}
	second, err := w.ScanTemplates(context.Background())
	if err != nil || len(second) != 0 {
		t.Fatalf("second scan = %v, %v", second, err)
	}
	if err := os.WriteFile(filepath.Join(cveDir, "CVE-2024-2222.yaml"), []byte("id: test"), 0644); err != nil {
		t.Fatal(err)
	}
	third, err := w.ScanTemplates(context.Background())
	if err != nil || len(third) != 1 || third[0] != "CVE-2024-2222" {
		t.Fatalf("third scan = %v, %v", third, err)
	}
}

func TestNucleiWatcherStartStop(t *testing.T) {
	w := NewNucleiWatcher(NucleiWatcherConfig{
		NucleiDir:  "/tmp/nuclei",
		RecipesDir: "/tmp/recipes",
		Interval:   10 * time.Second,
	})

	ctx := context.Background()

	// Start should succeed
	if err := w.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Second start should fail
	if err := w.Start(ctx); err == nil {
		t.Error("second Start should fail")
	}

	// Stop should work
	w.Stop()

	// Verify stopped
	w.mu.Lock()
	running := w.running
	w.mu.Unlock()

	if running {
		t.Error("watcher should not be running after Stop")
	}
}

func TestNucleiWatcherNotifyCallback(t *testing.T) {
	var notified []string
	w := &NucleiWatcher{
		seenCVEs:  make(map[string]bool),
		generator: &RecipeGenerator{},
		notifyNewCVE: func(cveID string) {
			notified = append(notified, cveID)
		},
	}

	w.mu.Lock()
	fn := w.notifyNewCVE
	w.mu.Unlock()

	if fn == nil {
		t.Fatal("notify callback not set")
	}

	fn("CVE-2024-1234")

	if len(notified) != 1 || notified[0] != "CVE-2024-1234" {
		t.Errorf("notified = %v, want [CVE-2024-1234]", notified)
	}
}

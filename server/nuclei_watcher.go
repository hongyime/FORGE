package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"forge/server/feedsources"
)

// NucleiWatcher watches the nuclei templates git repo for new CVE templates
// and triggers recipe generation.
type NucleiWatcher struct {
	mu           sync.Mutex
	nucleiDir    string             // path to nuclei templates repo
	recipesDir   string             // output: skills/cve-recipes/recipes
	seenCVEs     map[string]bool    // CVE IDs already processed
	interval     time.Duration      // check interval (default 1h)
	dryRun       bool               // if true, don't generate recipes
	running      bool               // watch loop active
	stopCh       chan struct{}      // stop signal
	generator    *RecipeGenerator   // recipe generator instance
	notifyNewCVE func(cveID string) // optional callback for new CVE discovery
}

// NucleiWatcherConfig configures the watcher.
type NucleiWatcherConfig struct {
	NucleiDir  string        // path to nuclei templates repo
	RecipesDir string        // output directory for generated recipes
	Interval   time.Duration // check interval (0 = default 1h)
	DryRun     bool          // enable dry-run mode
}

// NewNucleiWatcher creates a nuclei template watcher.
func NewNucleiWatcher(cfg NucleiWatcherConfig) *NucleiWatcher {
	interval := cfg.Interval
	if interval == 0 {
		interval = time.Hour
	}

	return &NucleiWatcher{
		nucleiDir:  cfg.NucleiDir,
		recipesDir: cfg.RecipesDir,
		seenCVEs:   make(map[string]bool),
		interval:   interval,
		dryRun:     cfg.DryRun,
		stopCh:     make(chan struct{}),
		generator:  NewRecipeGenerator(cfg.NucleiDir, cfg.RecipesDir),
	}
}

// SetDryRun enables or disables dry-run mode.
func (w *NucleiWatcher) SetDryRun(dry bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dryRun = dry
	w.generator.SetDryRun(dry)
}

// SetNotifyCallback sets a callback for new CVE discovery.
func (w *NucleiWatcher) SetNotifyCallback(fn func(cveID string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.notifyNewCVE = fn
}

// Start begins the watch loop. Returns error if already running.
func (w *NucleiWatcher) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return fmt.Errorf("nuclei_watcher: already running")
	}
	w.running = true
	w.mu.Unlock()

	go w.loop(ctx)
	return nil
}

// Stop halts the watch loop.
func (w *NucleiWatcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		close(w.stopCh)
		w.running = false
	}
}

// loop runs the periodic check.
func (w *NucleiWatcher) loop(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	// Initial check on start
	w.checkOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.checkOnce(ctx)
		}
	}
}

// checkOnce performs a single check for new templates.
func (w *NucleiWatcher) checkOnce(ctx context.Context) {
	// Pull latest templates
	if err := w.pullTemplates(ctx); err != nil {
		fmt.Printf("nuclei_watcher: pull failed: %v\n", err)
		return
	}

	// Find new CVE templates
	newCVEs, err := w.findNewCVETemplates(ctx)
	if err != nil {
		fmt.Printf("nuclei_watcher: find new templates failed: %v\n", err)
		return
	}

	if len(newCVEs) == 0 {
		return
	}

	// Queue CVEs for recipe generation
	w.queueForGeneration(ctx, newCVEs)
}

// pullTemplates pulls the latest templates from git.
func (w *NucleiWatcher) pullTemplates(ctx context.Context) error {
	if w.nucleiDir == "" {
		return fmt.Errorf("nuclei_dir not configured")
	}

	// Check if directory exists and is a git repo
	gitDir := filepath.Join(w.nucleiDir, ".git")
	if _, err := os.Stat(gitDir); os.IsNotExist(err) {
		return fmt.Errorf("nuclei_dir is not a git repository: %s", w.nucleiDir)
	}

	// Run git pull
	cmd := exec.CommandContext(ctx, "git", "pull", "--rebase")
	cmd.Dir = w.nucleiDir
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git pull: %w", err)
	}

	return nil
}

// cvePattern matches CVE IDs in filenames (CVE-YYYY-NNNNN or CVE-YYYY-NNNN).
var cvePattern = regexp.MustCompile(`(?i)^CVE-(\d{4})-(\d{4,})\.ya?ml$`)

// findNewCVETemplates finds CVE templates added since last check.
func (w *NucleiWatcher) findNewCVETemplates(ctx context.Context) ([]string, error) {
	// Get list of newly added CVE template files since last check
	cmd := exec.CommandContext(ctx, "git", "diff", "--name-only", "--diff-filter=A", "HEAD~1", "HEAD")
	cmd.Dir = w.nucleiDir
	output, err := cmd.Output()
	if err != nil {
		// On first run or shallow clone, HEAD~1 may not exist; scan all files instead
		return w.scanAllCVETemplates(ctx)
	}

	var newCVEs []string
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Extract CVE ID from filename
		filename := filepath.Base(line)
		if cveID := w.extractCVEID(filename); cveID != "" {
			w.mu.Lock()
			if !w.seenCVEs[cveID] {
				w.seenCVEs[cveID] = true
				newCVEs = append(newCVEs, cveID)
			}
			w.mu.Unlock()
		}
	}

	return newCVEs, nil
}

// scanAllCVETemplates scans all CVE template files in the repo.
func (w *NucleiWatcher) scanAllCVETemplates(ctx context.Context) ([]string, error) {
	var newCVEs []string

	// Walk common CVE template directories
	cveDirs := []string{
		filepath.Join(w.nucleiDir, "cves"),
		filepath.Join(w.nucleiDir, "http", "cves"),
		filepath.Join(w.nucleiDir, "network", "cves"),
		filepath.Join(w.nucleiDir, "javascript", "cves"),
		filepath.Join(w.nucleiDir, "cloud", "kubernetes", "cves"),
	}

	for _, dir := range cveDirs {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}

		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}

			filename := info.Name()
			if cveID := w.extractCVEID(filename); cveID != "" {
				w.mu.Lock()
				if !w.seenCVEs[cveID] {
					w.seenCVEs[cveID] = true
					newCVEs = append(newCVEs, cveID)
				}
				w.mu.Unlock()
			}
			return nil
		})
		if err != nil {
			fmt.Printf("nuclei_watcher: walk %s: %v\n", dir, err)
		}
	}

	return newCVEs, nil
}

// extractCVEID extracts a normalized CVE ID from a filename.
func (w *NucleiWatcher) extractCVEID(filename string) string {
	matches := cvePattern.FindStringSubmatch(filename)
	if matches == nil {
		return ""
	}

	// Normalize to uppercase CVE-YYYY-NNNNN
	year := matches[1]
	num := matches[2]
	return fmt.Sprintf("CVE-%s-%s", year, num)
}

// queueForGeneration queues CVEs for recipe generation via RecipeGenerator.
func (w *NucleiWatcher) queueForGeneration(ctx context.Context, cveIDs []string) {
	w.mu.Lock()
	dryRun := w.dryRun
	notifyFn := w.notifyNewCVE
	w.mu.Unlock()

	for _, cveID := range cveIDs {
		// Notify callback if set
		if notifyFn != nil {
			notifyFn(cveID)
		}

		// Check if template exists
		templatePath := w.findTemplatePath(cveID)
		if templatePath == "" {
			fmt.Printf("nuclei_watcher: no template found for %s\n", cveID)
			continue
		}

		// Check if recipe already exists
		recipePath := w.generator.recipePath(cveID)
		if _, err := os.Stat(recipePath); err == nil {
			continue // Recipe exists
		}

		if dryRun {
			fmt.Printf("[DRY-RUN] nuclei_watcher: would generate recipe for %s\n", cveID)
			continue
		}

		// Generate recipe using RecipeGenerator
		record := feedsources.Record{
			CVE:      cveID,
			Title:    fmt.Sprintf("Vulnerability %s", cveID),
			Source:   "nuclei-watcher",
			Class:    feedsources.ClassThreatIntel,
		}
		recipeContent := w.generator.generateCVERecipe(cveID, templatePath, record)
		if err := w.generator.writeRecipe(recipePath, recipeContent); err != nil {
			fmt.Printf("nuclei_watcher: write recipe %s: %v\n", recipePath, err)
			continue
		}
		fmt.Printf("nuclei_watcher: generated recipe for %s at %s\n", cveID, recipePath)
	}
}

// findTemplatePath locates the nuclei template for a CVE ID.
func (w *NucleiWatcher) findTemplatePath(cveID string) string {
	return w.generator.findNucleiTemplate(cveID)
}

// CheckNow performs an immediate check, bypassing the interval.
func (w *NucleiWatcher) CheckNow(ctx context.Context) ([]string, error) {
	// Pull latest templates
	if err := w.pullTemplates(ctx); err != nil {
		return nil, fmt.Errorf("pull templates: %w", err)
	}

	// Find new CVE templates
	newCVEs, err := w.findNewCVETemplates(ctx)
	if err != nil {
		return nil, fmt.Errorf("find new templates: %w", err)
	}

	if len(newCVEs) > 0 {
		w.queueForGeneration(ctx, newCVEs)
	}

	return newCVEs, nil
}

// ScanTemplates records and returns CVE templates not seen by this watcher.
// It deliberately does not update the templates repository or generate recipes.
func (w *NucleiWatcher) ScanTemplates(ctx context.Context) ([]string, error) {
	return w.scanAllCVETemplates(ctx)
}

// Stats returns watcher statistics.
func (w *NucleiWatcher) Stats() map[string]interface{} {
	w.mu.Lock()
	defer w.mu.Unlock()

	return map[string]interface{}{
		"running":     w.running,
		"interval":    w.interval.String(),
		"dry_run":     w.dryRun,
		"cves_seen":   len(w.seenCVEs),
		"nuclei_dir":  w.nucleiDir,
		"recipes_dir": w.recipesDir,
	}
}

// LoadSeenCVEs loads previously seen CVE IDs from the recipes directory.
func (w *NucleiWatcher) LoadSeenCVEs(ctx context.Context) error {
	if w.recipesDir == "" {
		return nil
	}

	// Scan existing recipes to populate seenCVEs
	entries, err := os.ReadDir(w.recipesDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read recipes dir: %w", err)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		// Recipe files are named cve-yyyy-nnnn.yaml
		if cveID := w.extractCVEID(name); cveID != "" {
			w.seenCVEs[cveID] = true
		}
	}

	return nil
}

// TriggerGeneration triggers recipe generation for queued CVEs via RecipeGenerator.
func (w *NucleiWatcher) TriggerGeneration(ctx context.Context) (int, error) {
	// Delegate to RecipeGenerator.GenerateFromKEV for KEV-based generation
	return w.generator.GenerateFromKEV(ctx)
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	defaultNucleiTemplatesDir = "/opt/nuclei-templates"
	defaultCustomTemplatesDir = "skills/nuclei-templates"
	versionFileName           = ".templates-version"
	configFileName            = ".templates-config.json"
)

var (
	versionRegex = regexp.MustCompile(`v?\d+\.\d+\.\d+`)
)

// TemplateRefreshResult summarizes the outcome of a nuclei template refresh run.
type TemplateRefreshResult struct {
	PreviousVersion string    `json:"previous_version"`
	NewVersion      string    `json:"new_version"`
	TemplatesCount  int       `json:"templates_count"`
	RefreshedAt     time.Time `json:"refreshed_at"`
}

// TemplatePuller is a function that retrieves newer templates into targetDir
// and returns the version identifier of the retrieved template set.
type TemplatePuller func(ctx context.Context, targetDir string) (string, error)

// TemplateRefresher manages runtime updating and hot-rebuilding of the Nuclei
// template catalog without requiring container rebuilds.
type TemplateRefresher struct {
	mu             sync.RWMutex
	templatesDir   string
	customPackDir  string
	currentVersion string
	puller         TemplatePuller
}

// TemplateRefresherOptions configures a TemplateRefresher instance.
type TemplateRefresherOptions struct {
	TemplatesDir  string
	CustomPackDir string
	Puller        TemplatePuller
}

// nucleiTemplatesDir resolves the canonical runtime templates directory:
// FORGE_NUCLEI_TEMPLATES env, else the image-baked default.
func nucleiTemplatesDir() string {
	if env := strings.TrimSpace(os.Getenv("FORGE_NUCLEI_TEMPLATES")); env != "" {
		return env
	}
	return defaultNucleiTemplatesDir
}

// NewTemplateRefresher creates a refresher for the specified directory.
func NewTemplateRefresher(opts TemplateRefresherOptions) (*TemplateRefresher, error) {
	tDir := strings.TrimSpace(opts.TemplatesDir)
	if tDir == "" {
		tDir = nucleiTemplatesDir()
	}

	cDir := strings.TrimSpace(opts.CustomPackDir)
	if cDir == "" {
		cDir = defaultCustomTemplatesDir
	}

	r := &TemplateRefresher{
		templatesDir:  tDir,
		customPackDir: cDir,
		puller:        opts.Puller,
	}

	if r.puller == nil {
		r.puller = r.defaultPull
	}

	// Read initial version if available
	r.currentVersion = r.readPersistedVersion()
	return r, nil
}

// CurrentVersion returns the currently recorded version of the active template set.
func (r *TemplateRefresher) CurrentVersion() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.currentVersion
}

// TemplatesDir returns the configured template directory path.
func (r *TemplateRefresher) TemplatesDir() string {
	return r.templatesDir
}

// readPersistedVersion reads version from version file or config file.
func (r *TemplateRefresher) readPersistedVersion() string {
	// Check .templates-version
	vf := filepath.Join(r.templatesDir, versionFileName)
	if data, err := os.ReadFile(vf); err == nil {
		v := strings.TrimSpace(string(data))
		if v != "" {
			return v
		}
	}

	// Check .templates-config.json
	cf := filepath.Join(r.templatesDir, configFileName)
	if data, err := os.ReadFile(cf); err == nil {
		var cfg struct {
			Version string `json:"nuclei-templates-version"`
		}
		if err := json.Unmarshal(data, &cfg); err == nil && cfg.Version != "" {
			return cfg.Version
		}
	}

	return "unknown"
}

// writePersistedVersion stores the version in both .templates-version and .templates-config.json.
func (r *TemplateRefresher) writePersistedVersion(version string) error {
	if version == "" {
		return errors.New("cannot persist empty template version")
	}

	vf := filepath.Join(r.templatesDir, versionFileName)
	if err := os.WriteFile(vf, []byte(version+"\n"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", versionFileName, err)
	}

	cf := filepath.Join(r.templatesDir, configFileName)
	cfg := map[string]any{
		"nuclei-templates-directory": r.templatesDir,
		"nuclei-templates-version":   version,
		"updated_at":                 time.Now().UTC().Format(time.RFC3339),
	}
	if existing, err := os.ReadFile(cf); err == nil {
		_ = json.Unmarshal(existing, &cfg)
		cfg["nuclei-templates-version"] = version
	}
	if b, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		_ = os.WriteFile(cf, b, 0o644)
	}

	return nil
}

// defaultPull implements production template pulling using git pull or nuclei CLI.
func (r *TemplateRefresher) defaultPull(ctx context.Context, targetDir string) (string, error) {
	// If it's a git repo, git pull
	if _, err := os.Stat(filepath.Join(targetDir, ".git")); err == nil {
		cmd := exec.CommandContext(ctx, "git", "-C", targetDir, "pull", "--ff-only")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git pull failed: %w (output: %s)", err, string(out))
		}
		// Get current tag or commit
		tagCmd := exec.CommandContext(ctx, "git", "-C", targetDir, "describe", "--tags", "--always")
		if tagOut, err := tagCmd.Output(); err == nil {
			return strings.TrimSpace(string(tagOut)), nil
		}
	}

	// Seed an empty persistent dir from the image-baked tree so first boot
	// works offline; nuclei -ut below then brings it current.
	if targetDir != defaultNucleiTemplatesDir && countYamlTemplates(targetDir) == 0 {
		_ = seedNucleiTemplates(targetDir, defaultNucleiTemplatesDir)
	}

	// Try nuclei -ut -ud <targetDir>
	if nucleiPath, err := exec.LookPath("nuclei"); err == nil {
		cmd := exec.CommandContext(ctx, nucleiPath, "-ut", "-ud", targetDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("nuclei -ut failed: %w (output: %s)", err, string(out))
		}
		// Search output for version
		if match := versionRegex.FindString(string(out)); match != "" {
			return match, nil
		}
	}

	// Fallback to checking config
	if v := r.readPersistedVersion(); v != "unknown" {
		return v, nil
	}

	return fmt.Sprintf("refresh-%d", time.Now().Unix()), nil
}

func seedNucleiTemplates(dst, src string) error {
	info, err := os.Stat(src)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("seed source unavailable")
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() == ".git" {
			if d != nil && d.IsDir() && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			_ = os.MkdirAll(target, 0o755)
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode()&fs.ModeSymlink == 0 {
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			copyFile(p, target)
		}
		return nil
	})
}

// Rebuild rebuilds the combined template tree:
// 1. Links all category cves (http/cves, network/cves, etc.) into <targetDir>/cves/
// 2. Merges self-authored custom templates from customDir into <targetDir>/forge/
func (r *TemplateRefresher) Rebuild() error {
	targetDir := r.templatesDir
	customDir := r.customPackDir

	// 1. Consolidate cves directory
	cvesDir := filepath.Join(targetDir, "cves")
	if err := os.MkdirAll(cvesDir, 0o755); err != nil {
		return fmt.Errorf("mkdir cves: %w", err)
	}

	for _, d := range []string{"http", "network", "code", "javascript", "dast", "headless"} {
		srcDir := filepath.Join(targetDir, d, "cves")
		if info, err := os.Stat(srcDir); err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(srcDir, func(path string, de fs.DirEntry, err error) error {
			if err != nil || de == nil || de.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(srcDir, path)
			if err != nil {
				return nil
			}
			dest := filepath.Join(cvesDir, rel)
			_ = os.MkdirAll(filepath.Dir(dest), 0o755)
			// Copy or symlink
			copyFileIfMissing(path, dest)
			return nil
		})
	}

	// 2. Merge custom templates (e.g. skills/nuclei-templates/forge-*.yaml) into <targetDir>/forge/
	forgeDir := filepath.Join(targetDir, "forge")
	if err := os.MkdirAll(forgeDir, 0o755); err != nil {
		return fmt.Errorf("mkdir forge: %w", err)
	}

	if info, err := os.Stat(customDir); err == nil && info.IsDir() {
		entries, err := os.ReadDir(customDir)
		if err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				if strings.HasPrefix(name, "forge-") && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
					src := filepath.Join(customDir, name)
					dest := filepath.Join(forgeDir, name)
					copyFile(src, dest)
				}
			}
		}
	}

	return nil
}

// Refresh performs a hot reload / refresh cycle:
// pulls newer templates, rebuilds the catalog structure, records the new version,
// and counts available templates.
func (r *TemplateRefresher) Refresh(ctx context.Context) (*TemplateRefreshResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	prevVer := r.currentVersion

	// 1. Pull newer templates
	newVer, err := r.puller(ctx, r.templatesDir)
	if err != nil {
		return nil, fmt.Errorf("pull newer templates: %w", err)
	}
	if newVer == "" {
		newVer = "updated-" + time.Now().UTC().Format("20060102T150405Z")
	}

	// 2. Rebuild catalog structure (CVE links + forge pack)
	if err := r.Rebuild(); err != nil {
		return nil, fmt.Errorf("rebuild template catalog: %w", err)
	}

	// 3. Record new version
	if err := r.writePersistedVersion(newVer); err != nil {
		return nil, fmt.Errorf("record template version: %w", err)
	}
	r.currentVersion = newVer

	// 4. Count templates
	count := countYamlTemplates(r.templatesDir)

	return &TemplateRefreshResult{
		PreviousVersion: prevVer,
		NewVersion:      newVer,
		TemplatesCount:  count,
		RefreshedAt:     time.Now().UTC(),
	}, nil
}

// StartScheduledRefresh runs periodic template refresh in the background until ctx is cancelled.
func (r *TemplateRefresher) StartScheduledRefresh(ctx context.Context, interval time.Duration, onError func(error)) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	go func() {
		// Run once immediately: a ticker-only start deferred freshness by a
		// full interval after every restart (templates stayed at image-build
		// vintage for up to 24h).
		if res, err := func() (*TemplateRefreshResult, error) {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
			defer cancel()
			return r.Refresh(cctx)
		}(); err != nil {
			if onError != nil {
				onError(err)
			} else {
				log.Printf("[nuclei-refresh] initial refresh failed: %v", err)
			}
		} else {
			log.Printf("[nuclei-refresh] templates refreshed: %s -> %s (%d templates)",
				res.PreviousVersion, res.NewVersion, res.TemplatesCount)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				res, err := r.Refresh(ctx)
				if err != nil {
					if onError != nil {
						onError(err)
					} else {
						log.Printf("[nuclei-refresh] scheduled refresh failed: %v", err)
					}
				} else {
					log.Printf("[nuclei-refresh] templates refreshed: %s -> %s (%d templates)",
						res.PreviousVersion, res.NewVersion, res.TemplatesCount)
				}
			}
		}
	}()
}

func countYamlTemplates(dir string) int {
	count := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			count++
		}
		return nil
	})
	return count
}

func copyFile(src, dst string) {
	in, err := os.Open(src)
	if err != nil {
		return
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return
	}
	defer out.Close()

	_, _ = io.Copy(out, in)
}

func copyFileIfMissing(src, dst string) {
	if _, err := os.Stat(dst); err == nil {
		return
	}
	copyFile(src, dst)
}

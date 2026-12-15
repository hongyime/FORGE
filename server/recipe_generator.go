package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"forge/agent/recipes"
	"forge/server/feedsources"
)

// RecipeGenerator auto-generates CVE recipes from KEV feed + nuclei templates.
type RecipeGenerator struct {
	kevClient  *feedsources.Client
	nucleiDir  string // path to nuclei templates repo
	recipesDir string // output: skills/cve-recipes/recipes
	dryRun     bool   // if true, don't write files
}

// NewRecipeGenerator creates a recipe generator.
func NewRecipeGenerator(nucleiDir, recipesDir string) *RecipeGenerator {
	return &RecipeGenerator{
		kevClient:  feedsources.NewClient(),
		nucleiDir:  nucleiDir,
		recipesDir: recipesDir,
	}
}

// SetDryRun enables dry-run mode (no file writes).
func (g *RecipeGenerator) SetDryRun(dry bool) {
	g.dryRun = dry
}

// GenerateFromKEV generates recipes for KEV entries that have nuclei templates.
// Returns count of recipes generated.
func (g *RecipeGenerator) GenerateFromKEV(ctx context.Context) (int, error) {
	// Fetch KEV catalog
	var kevRecords []feedsources.Record
	sink := func(r feedsources.Record) error {
		if r.KEV {
			kevRecords = append(kevRecords, r)
		}
		return nil
	}

	kevURL := "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	_, err := g.kevClient.FetchKEV(ctx, kevURL, sink)
	if err != nil {
		return 0, fmt.Errorf("recipe_gen: fetch KEV: %w", err)
	}

	var generated int
	for _, record := range kevRecords {
		// Check if recipe already exists
		recipePath := g.recipePath(record.CVE)
		if _, err := os.Stat(recipePath); err == nil {
			continue // Already exists
		}

		// Find nuclei template
		template := g.findNucleiTemplate(record.CVE)
		if template == "" {
			continue // No template, can't auto-generate
		}

		// Generate recipe
		recipe := g.generateCVERecipe(record.CVE, template, record)
		if g.dryRun {
			fmt.Printf("[DRY-RUN] Would generate: %s\n", recipePath)
			generated++
			continue
		}

		// Write recipe file
		if err := g.writeRecipe(recipePath, recipe); err != nil {
			fmt.Printf("recipe_gen: write %s: %v\n", recipePath, err)
			continue
		}
		generated++
	}

	return generated, nil
}

// findNucleiTemplate finds the nuclei template path for a CVE.
func (g *RecipeGenerator) findNucleiTemplate(cveID string) string {
	if g.nucleiDir == "" {
		return ""
	}

	// Parse CVE ID: CVE-YYYY-NNNNN
	parts := strings.SplitN(cveID, "-", 3)
	if len(parts) != 3 {
		return ""
	}
	year := parts[1]

	// Check common template locations
	templates := []string{
		filepath.Join(g.nucleiDir, "cves", year, cveID+".yaml"),
		filepath.Join(g.nucleiDir, "cves", year, strings.ToLower(cveID)+".yaml"),
		filepath.Join(g.nucleiDir, "http", "cves", year, cveID+".yaml"),
		filepath.Join(g.nucleiDir, "network", "cves", year, cveID+".yaml"),
	}

	for _, t := range templates {
		if _, err := os.Stat(t); err == nil {
			return t
		}
	}
	return ""
}

// recipePath returns the output path for a CVE recipe.
func (g *RecipeGenerator) recipePath(cveID string) string {
	// Normalize to lowercase for consistency
	cveLower := strings.ToLower(cveID)
	return filepath.Join(g.recipesDir, cveLower+".yaml")
}

// generateCVERecipe creates a recipe YAML for a CVE.
func (g *RecipeGenerator) generateCVERecipe(cveID, templatePath string, record feedsources.Record) string {
	// Extract product name from record if available
	product := "application"
	if record.Title != "" {
		product = record.Title
	}

	// Determine template relative path for nuclei -t flag
	templateRel := ""
	if g.nucleiDir != "" {
		rel, err := filepath.Rel(g.nucleiDir, templatePath)
		if err == nil {
			templateRel = rel
		}
	}
	if templateRel == "" {
		templateRel = filepath.Join("cves", strings.SplitN(cveID, "-", 3)[1], cveID+".yaml")
	}

	// Generate YAML content
	return fmt.Sprintf(`id: %s
match:
  goal_type: [exploit, enum]
  asset_type: [service, app, web, endpoint]
  prior_state:
    - target-authorization-confirmed
notes: "%s (%s) check on authorized {url}. KEV catalog entry with known exploitation. Read-only check."
steps:
  - tool: bash
    params:
      command: |
        for tool in nuclei curl; do
          if command -v "$tool" >/dev/null 2>&1; then echo "tool_${tool}=present"; else echo "tool_${tool}=absent"; fi
        done
    needs_llm: false
    timeout_seconds: 10
    continue_on_error: true
    transport: local
  - tool: bash
    params:
      command: |
        if command -v nuclei >/dev/null 2>&1; then
          timeout 180 nuclei -t %s -u "{url}" -silent -json 2>&1 | head -100
        else
          echo "nuclei_skipped=binary-absent"
        fi
    needs_llm: false
    timeout_seconds: 200
    continue_on_error: true
    transport: proxy
  - tool: bash
    params:
      handoff: planner
      objective: 'Review nuclei output for %s on {url}. This CVE is in the KEV catalog with known active exploitation. Exploitation requires explicit authorization.'
    needs_llm: true
    timeout_seconds: 1
    continue_on_error: false
    transport: local
noise: 4
entry: code-exec
produces: [foothold]
reversible: false
preconditions: [target-authorization-confirmed]
# Auto-generated from KEV catalog on %s
# KEV due date: %s
`, strings.ToLower(cveID), product, cveID, templateRel, cveID, time.Now().Format("2006-01-02"), record.DueDate)
}

// writeRecipe writes a recipe file.
func (g *RecipeGenerator) writeRecipe(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// Stats returns generation statistics.
func (g *RecipeGenerator) Stats(ctx context.Context) (map[string]int, error) {
	stats := map[string]int{
		"kev_entries":    0,
		"recipes_exists": 0,
		"has_template":   0,
		"can_generate":   0,
	}

	// Count KEV entries
	var kevRecords []feedsources.Record
	sink := func(r feedsources.Record) error {
		if r.KEV {
			kevRecords = append(kevRecords, r)
		}
		return nil
	}
	_, err := g.kevClient.FetchKEV(ctx, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", sink)
	if err != nil {
		return nil, err
	}
	stats["kev_entries"] = len(kevRecords)

	for _, r := range kevRecords {
		recipePath := g.recipePath(r.CVE)
		if _, err := os.Stat(recipePath); err == nil {
			stats["recipes_exists"]++
		}

		template := g.findNucleiTemplate(r.CVE)
		if template != "" {
			stats["has_template"]++
			if _, err := os.Stat(recipePath); err != nil {
				stats["can_generate"]++
			}
		}
	}

	return stats, nil
}

// GTFOBinsSync syncs GTFOBins recipes from the JSON catalog.
type GTFOBinsSync struct {
	client     *feedsources.Client
	recipesDir string
	dryRun     bool
}

// NewGTFOBinsSync creates a GTFOBins syncer.
func NewGTFOBinsSync(recipesDir string) *GTFOBinsSync {
	return &GTFOBinsSync{
		client:     feedsources.NewClient(),
		recipesDir: recipesDir,
	}
}

// SetDryRun enables dry-run mode.
func (s *GTFOBinsSync) SetDryRun(dry bool) {
	s.dryRun = dry
}

// GTFOBinsFunction represents escape methods.
type GTFOBinsFunction struct {
	Code []string `json:"code"`
}

// gtfobinsSourceURL is the canonical GTFOBins catalog: the upstream git repo
// tarball (the old gtfobins.github.io/gtfobins.json endpoint is gone -- the
// domain moved and the JSON file 404s). Each _gtfobins/<binary> file carries
// YAML front matter with functions.<type>[].code + contexts.
const gtfobinsSourceURL = "https://codeload.github.com/GTFOBins/GTFOBins.github.io/tar.gz/refs/heads/master"

type gtfobinsFile struct {
	Functions map[string][]struct {
		Code     string         `yaml:"code"`
		Contexts map[string]any `yaml:"contexts"`
	} `yaml:"functions"`
}

// Sync fetches the GTFOBins catalog tarball and generates missing recipes.
// Existing files are never overwritten (the curated static recipes win).
func (s *GTFOBinsSync) Sync(ctx context.Context) (int, error) {
	body, err := s.client.Fetch(ctx, gtfobinsSourceURL)
	if err != nil {
		return 0, fmt.Errorf("gtfobins: fetch: %w", err)
	}
	defer body.Close()
	gz, err := gzip.NewReader(body)
	if err != nil {
		return 0, fmt.Errorf("gtfobins: gzip: %w", err)
	}
	defer gz.Close()

	generated := 0
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return generated, fmt.Errorf("gtfobins: tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.Contains(hdr.Name, "/_gtfobins/") {
			continue
		}
		name := filepath.Base(hdr.Name)
		raw, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			continue
		}
		generated += s.syncGTFOBinsBinary(name, raw)
	}
	return generated, nil
}

func (s *GTFOBinsSync) syncGTFOBinsBinary(name string, raw []byte) int {
	text := string(raw)
	if !strings.HasPrefix(text, "---") {
		return 0
	}
	if end := strings.Index(text[3:], "\n---"); end >= 0 {
		text = text[3 : 3+end]
	}
	var parsed gtfobinsFile
	if err := yaml.Unmarshal([]byte(text), &parsed); err != nil {
		return 0
	}
	seen := make(map[string]bool)
	generated := 0
	write := func(escape, file string, fn *GTFOBinsFunction) {
		if seen[file] {
			return
		}
		seen[file] = true
		path := filepath.Join(s.recipesDir, file)
		if _, err := os.Stat(path); err == nil {
			return // curated or previously generated recipe wins
		}
		recipe := s.generateGTFOBinsRecipe(name, escape, fn)
		if s.dryRun {
			fmt.Printf("[DRY-RUN] Would generate: %s\n", path)
		} else if err := s.writeRecipe(path, recipe); err != nil {
			fmt.Printf("gtfobins: write %s: %v\n", path, err)
			return
		}
		generated++
	}
	for funcType, entries := range parsed.Functions {
		if len(entries) == 0 || strings.TrimSpace(entries[0].Code) == "" {
			continue
		}
		fn := &GTFOBinsFunction{Code: []string{entries[0].Code}}
		_, suid := entries[0].Contexts["suid"]
		_, sudo := entries[0].Contexts["sudo"]
		slug := kebabSlug(name)
		switch {
		case suid:
			write("suid", fmt.Sprintf("gtfobins-%s.yaml", slug), fn)
		case sudo:
			write("sudo", fmt.Sprintf("gtfobins-%s-sudo.yaml", slug), fn)
		default:
			write(funcType, fmt.Sprintf("gtfobins-%s-%s.yaml", slug, kebabSlug(funcType)), fn)
		}
	}
	return generated
}

// kebabSlug lowercases s and maps every run of non-[a-z0-9] to one '-'
// (upstream binary names like "R" or "7z" must yield kebab-case recipe ids).
func kebabSlug(s string) string {
	var b strings.Builder
	lastDash := true // also trims leading separators
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

var placeholderPattern = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// escapePlaceholders prefixes upstream {name} tokens with '%' -- the loader's
// escape hatch (placeholderSpans skips %-prefixed tokens), so payloads stay
// verbatim for the planner instead of failing validation/substitution.
func escapePlaceholders(s string) string {
	return placeholderPattern.ReplaceAllString(s, "%{$1}")
}

// generateGTFOBinsRecipe creates a GTFOBins recipe.
func (s *GTFOBinsSync) generateGTFOBinsRecipe(name, escapeType string, fn *GTFOBinsFunction) string {
	// Get first code snippet
	payload := ""
	if len(fn.Code) > 0 {
		payload = fn.Code[0]
	}
	discover := fmt.Sprintf("command -v %s; ls -l $(command -v %s) 2>/dev/null", name, name)
	if escapeType == "suid" {
		// Targeted stat of the resolved binary only: recursive find / is
		// exactly the loud anti-pattern quiet-first recon avoids.
		discover = fmt.Sprintf("command -v %s; ls -l \"$(command -v %s)\" 2>/dev/null; stat -c '%%a %%U %%n' \"$(command -v %s)\" 2>/dev/null", name, name, name)
	}

	return fmt.Sprintf(`id: gtfobins-%s-%s`, kebabSlug(name), kebabSlug(escapeType)) + fmt.Sprintf(`
match:
  goal_type: [post, exploit]
  asset_type: [service, host]
  prior_state:
    - target-authorization-confirmed
    - os-linux
notes: "GTFOBins %s %s escape on authorized {host}. Read-only discovery."
steps:
  - tool: bash
    transport: target
    params:
      command: |
        %s
    needs_llm: false
    timeout_seconds: 60
    continue_on_error: true
  - tool: bash
    params:
      handoff: planner
      payload: %s
      inverse: 'shell-only, no persistent changes'
      objective: 'Authorize %s %s escape on {host}.'
    needs_llm: true
    timeout_seconds: 1
noise: 3
entry: code-exec
produces: [foothold]
reversible: true
preconditions: [target-authorization-confirmed, os-linux]
# Auto-generated from GTFOBins on %s
`, name, escapeType, discover, yamlQuote(escapePlaceholders(payload)), name, escapeType, time.Now().Format("2006-01-02"))
}

// writeRecipe writes a recipe file.
func (s *GTFOBinsSync) writeRecipe(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// LOLBASSync syncs LOLBAS recipes from the JSON catalog.
type LOLBASSync struct {
	client     *feedsources.Client
	recipesDir string
	dryRun     bool
}

// NewLOLBASSync creates a LOLBAS syncer.
func NewLOLBASSync(recipesDir string) *LOLBASSync {
	return &LOLBASSync{
		client:     feedsources.NewClient(),
		recipesDir: recipesDir,
	}
}

// SetDryRun enables dry-run mode.
func (s *LOLBASSync) SetDryRun(dry bool) {
	s.dryRun = dry
}

// LOLBASEntry represents one binary in the LOLBAS JSON.
type LOLBASEntry struct {
	Name        string `json:"Name"`
	Description string `json:"Description"`
	Commands    []struct {
		Command     string `json:"Command"`
		Description string `json:"Description"`
		Category    string `json:"Category"`
	} `json:"Commands"`
}

// Sync fetches LOLBAS JSON and generates/updates recipes.
func (s *LOLBASSync) Sync(ctx context.Context) (int, error) {
	url := "https://lolbas-project.github.io/api/lolbas.json"
	body, err := s.client.Fetch(ctx, url)
	if err != nil {
		return 0, fmt.Errorf("lolbas: fetch: %w", err)
	}
	defer body.Close()

	var entries []LOLBASEntry
	if err := json.NewDecoder(body).Decode(&entries); err != nil {
		return 0, fmt.Errorf("lolbas: decode: %w", err)
	}

	var generated int
	for _, entry := range entries {
		recipe := s.generateLOLBASRecipe(entry)
		path := filepath.Join(s.recipesDir, fmt.Sprintf("lolbin-%s.yaml", kebabSlug(entry.Name)))
		if _, err := os.Stat(path); err == nil {
			continue // curated or previously generated recipe wins
		}
		if s.dryRun {
			fmt.Printf("[DRY-RUN] Would generate: %s\n", path)
		} else if err := s.writeRecipe(path, recipe); err != nil {
			fmt.Printf("lolbas: write %s: %v\n", path, err)
			continue
		}
		generated++
	}

	return generated, nil
}

// generateLOLBASRecipe creates a LOLBAS recipe.
func (s *LOLBASSync) generateLOLBASRecipe(entry LOLBASEntry) string {
	// Get first command as example
	command := ""
	if len(entry.Commands) > 0 {
		command = entry.Commands[0].Command
	}

	return fmt.Sprintf(`id: lolbin-%s
match:
  goal_type: [post, exploit]
  asset_type: [service, host]
  prior_state:
    - target-authorization-confirmed
    - os-windows
notes: %s
steps:
  - tool: bash
    transport: target
    params:
      command: %s
    needs_llm: false
    timeout_seconds: 30
    continue_on_error: true
  - tool: bash
    params:
      handoff: planner
      payload: %s
      inverse: 'shell-only, no persistent changes'
      objective: %s
    needs_llm: true
    timeout_seconds: 1
noise: 3
entry: code-exec
produces: [foothold]
reversible: true
preconditions: [target-authorization-confirmed, os-windows]
# Auto-generated from LOLBAS
`, kebabSlug(entry.Name), yamlQuote(fmt.Sprintf("Windows %s LOLBin on authorized {host}. %s", entry.Name, entry.Description)), yamlQuote(fmt.Sprintf("where %s 2>&1 | head -5", entry.Name)), yamlQuote(escapePlaceholders(command)), yamlQuote(fmt.Sprintf("Authorize %s LOLBin execution on {host}.", entry.Name)))
}

func yamlQuote(s string) string { return strconv.Quote(s) }

// writeRecipe writes a recipe file.
func (s *LOLBASSync) writeRecipe(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// DynamicChainBuilder builds chains from current state to goal.
type DynamicChainBuilder struct {
	recipeSet *recipes.Set
}

// NewDynamicChainBuilder creates a chain builder.
func NewDynamicChainBuilder(recipeSet *recipes.Set) *DynamicChainBuilder {
	return &DynamicChainBuilder{recipeSet: recipeSet}
}

// BuildChain finds a sequence of recipes from current state to goal.
func (b *DynamicChainBuilder) BuildChain(from recipes.State, goal string) []recipes.Recipe {
	if b.recipeSet == nil {
		return nil
	}

	var chain []recipes.Recipe
	visited := make(map[string]bool)
	maxDepth := 10

	for depth := 0; depth < maxDepth; depth++ {
		// Find recipes matching current state
		var matching []recipes.Recipe
		for _, r := range b.recipeSet.Recipes() {
			if visited[r.ID] {
				continue
			}
			if b.recipeMatches(r, from) {
				matching = append(matching, r)
			}
		}

		if len(matching) == 0 {
			break // No more recipes can run
		}

		// Score by progress toward goal
		best := b.scoreBest(matching, goal)
		if best.ID == "" {
			break
		}

		chain = append(chain, best)
		visited[best.ID] = true

		// Update state (simplified - real impl would track produces)
		if b.goalReached(from, goal) {
			break
		}
	}

	return chain
}

// recipeMatches checks if a recipe matches the current state.
func (b *DynamicChainBuilder) recipeMatches(r recipes.Recipe, st recipes.State) bool {
	goalMatch := anyFieldMatches(r.Match.GoalType, []string{st.GoalType})
	assetMatch := anyFieldMatches(r.Match.AssetType, st.AssetTypes)
	priorMatch := allFieldsMatch(r.Match.PriorState, st.PriorState)
	return goalMatch && assetMatch && priorMatch
}

// scoreBest returns the recipe most likely to progress toward goal.
func (b *DynamicChainBuilder) scoreBest(candidates []recipes.Recipe, goal string) recipes.Recipe {
	// Prefer recipes that produce things related to the goal
	for _, r := range candidates {
		for _, p := range r.Produces {
			if strings.Contains(strings.ToLower(p), strings.ToLower(goal)) {
				return r
			}
		}
	}
	// Fall back to first matching recipe
	if len(candidates) > 0 {
		return candidates[0]
	}
	return recipes.Recipe{}
}

// goalReached checks if the goal has been achieved.
func (b *DynamicChainBuilder) goalReached(state recipes.State, goal string) bool {
	// Simplified - real impl would check produces/prior_state
	return false
}

func anyFieldMatches(patterns []string, values []string) bool {
	for _, p := range patterns {
		if p == "*" || p == "" {
			return true
		}
		for _, v := range values {
			if strings.EqualFold(p, v) {
				return true
			}
		}
	}
	return len(patterns) == 0
}

func allFieldsMatch(patterns, values []string) bool {
	for _, p := range patterns {
		if p == "*" || p == "" {
			continue
		}
		found := false
		for _, v := range values {
			if strings.EqualFold(p, v) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

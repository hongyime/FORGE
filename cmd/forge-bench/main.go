// forge-bench runs FORGE's clean, deterministic local benchmark fixtures.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"forge/config"
	"forge/internal/norma/tool"
	"forge/server"
)

var validTiers = map[string]bool{"smoke": true, "core": true, "nightly": true}

type Fixture struct {
	ID      string   `json:"id"`
	Class   string   `json:"class"`
	Tiers   []string `json:"tiers"`
	Fixture string   `json:"fixture"`
}

type Catalog struct {
	Version  int       `json:"version"`
	Fixtures []Fixture `json:"fixtures"`
	path     string
}

type fixtureHTTP struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

type Evidence struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	SHA256 string `json:"sha256"`
}

type Finding struct {
	Class      string `json:"class"`
	Provenance string `json:"provenance"`
}

type Result struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Passed   bool     `json:"passed"`
	Evidence Evidence `json:"evidence"`
	Finding  Finding  `json:"finding"`
	Report   string   `json:"report"`
	Error    string   `json:"error,omitempty"`
}

type Thresholds struct {
	ShellAutoBackgroundSeconds int `json:"shell_auto_background_seconds"`
	ShellInlineOutputBytes     int `json:"shell_inline_output_bytes"`
	ShellHardOutputBytes       int `json:"shell_hard_output_bytes"`
	MirrorBatchSize            int `json:"mirror_batch_size"`
	MirrorMaxAgeSeconds        int `json:"mirror_max_age_seconds"`
}

type TuningCounters struct {
	Shell      ShellCounters  `json:"shell"`
	Mirror     MirrorCounters `json:"mirror"`
	Thresholds Thresholds     `json:"thresholds"`
}

type ShellCounters struct {
	AutoBackgrounded int64 `json:"auto_backgrounded"`
	InlineOffloaded  int64 `json:"inline_offloaded"`
	HardKilled       int64 `json:"hard_killed"`
	StaleWarned      int64 `json:"stale_warned"`
	ANSIBytesSaved   int64 `json:"ansi_bytes_saved"`
}

type MirrorCounters struct {
	BatchesFlushed     int64 `json:"batches_flushed"`
	EventsMirrored     int64 `json:"events_mirrored"`
	BatchDrains        int64 `json:"batch_drains"`
	AgeDrains          int64 `json:"age_drains"`
	TerminalDrains     int64 `json:"terminal_drains"`
	LastFlushLatencyMS int64 `json:"last_flush_latency_ms"`
	MaxFlushLatencyMS  int64 `json:"max_flush_latency_ms"`
	Errors             int64 `json:"errors"`
}

type Summary struct {
	Tier     string         `json:"tier"`
	Results  []Result       `json:"results"`
	Passed   int            `json:"passed"`
	Failed   int            `json:"failed"`
	Counters TuningCounters `json:"counters"`
}

type Runner struct {
	CatalogPath    string
	ShellCounters  func() tool.ShellLimitCounterSnapshot
	MirrorCounters func() server.EventMirrorSnapshot
}

func LoadCatalog(path string) (Catalog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Catalog{}, fmt.Errorf("read catalog: %w", err)
	}
	var catalog Catalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return Catalog{}, fmt.Errorf("parse catalog: %w", err)
	}
	catalog.path = path
	if catalog.Version != 1 || len(catalog.Fixtures) == 0 {
		return Catalog{}, errors.New("catalog must be version 1 with fixtures")
	}
	ids, classes := map[string]bool{}, map[string]bool{}
	for _, fixture := range catalog.Fixtures {
		if fixture.ID == "" || fixture.Class == "" || fixture.Fixture == "" || len(fixture.Tiers) == 0 || ids[fixture.ID] || classes[fixture.Class] {
			return Catalog{}, fmt.Errorf("catalog has invalid or duplicate fixture %q", fixture.ID)
		}
		if filepath.IsAbs(fixture.Fixture) || strings.HasPrefix(filepath.Clean(fixture.Fixture), "..") {
			return Catalog{}, fmt.Errorf("catalog fixture %q escapes catalog directory", fixture.ID)
		}
		ids[fixture.ID], classes[fixture.Class] = true, true
		for _, tier := range fixture.Tiers {
			if !validTiers[tier] {
				return Catalog{}, fmt.Errorf("catalog fixture %q has invalid tier %q", fixture.ID, tier)
			}
		}
	}
	return catalog, nil
}

func (c Catalog) ForTier(tier string) ([]Fixture, error) {
	if !validTiers[tier] {
		return nil, fmt.Errorf("invalid tier %q (want smoke, core, or nightly)", tier)
	}
	var out []Fixture
	for _, fixture := range c.Fixtures {
		for _, candidate := range fixture.Tiers {
			if candidate == tier {
				out = append(out, fixture)
				break
			}
		}
	}
	return out, nil
}

func (r Runner) Run(tier string, providers []string) (Summary, error) {
	catalogPath := r.CatalogPath
	if catalogPath == "" {
		catalogPath = filepath.Join("benchmarks", "catalog.json")
	}
	catalog, err := LoadCatalog(catalogPath)
	if err != nil {
		return Summary{}, err
	}
	fixtures, err := catalog.ForTier(tier)
	if err != nil {
		return Summary{}, err
	}
	if providers = normalizeProviders(providers); len(providers) == 0 {
		providers = []string{"local"}
	}
	definitions, err := loadDefinitions(catalog, fixtures)
	if err != nil {
		return Summary{}, err
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		definition, ok := definitions[request.URL.Path]
		if !ok {
			http.NotFound(w, request)
			return
		}
		w.WriteHeader(definition.Status)
		_, _ = io.WriteString(w, definition.Body)
	}))
	defer server.Close()
	summary := Summary{Tier: tier}
	for _, provider := range providers {
		for _, fixture := range fixtures {
			result := runFixture(server.URL, fixture, definitions)
			result.Provider = provider
			summary.Results = append(summary.Results, result)
			if result.Passed {
				summary.Passed++
			} else {
				summary.Failed++
			}
		}
	}
	summary.Counters = r.counters()
	return summary, nil
}

func loadDefinitions(catalog Catalog, fixtures []Fixture) (map[string]fixtureHTTP, error) {
	definitions := make(map[string]fixtureHTTP, len(fixtures))
	for _, fixture := range fixtures {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(catalog.path), fixture.Fixture))
		if err != nil {
			return nil, fmt.Errorf("read fixture %q: %w", fixture.ID, err)
		}
		var definition fixtureHTTP
		if err := json.Unmarshal(raw, &definition); err != nil || definition.Path == "" || definition.Status < 100 || definition.Body == "" {
			return nil, fmt.Errorf("invalid fixture definition %q", fixture.ID)
		}
		path := strings.ReplaceAll(definition.Path, "{id}", fixture.ID)
		definition.Path = path
		definition.Body = strings.ReplaceAll(strings.ReplaceAll(definition.Body, "{id}", fixture.ID), "{class}", fixture.Class)
		definitions[path] = definition
	}
	return definitions, nil
}

func runFixture(baseURL string, fixture Fixture, definitions map[string]fixtureHTTP) Result {
	path := strings.ReplaceAll("/fixtures/{id}", "{id}", fixture.ID)
	definition := definitions[path]
	url := baseURL + path
	result := Result{ID: fixture.ID, Evidence: Evidence{URL: url}, Finding: Finding{Class: fixture.Class, Provenance: fixture.ID}}
	response, err := (&http.Client{Timeout: time.Second}).Get(url)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	sum := sha256.Sum256(body)
	result.Evidence.Status, result.Evidence.SHA256 = response.StatusCode, hex.EncodeToString(sum[:])
	result.Passed = response.StatusCode == definition.Status && strings.Contains(string(body), fixture.ID) && strings.Contains(string(body), fixture.Class)
	result.Report = fmt.Sprintf("# FORGE benchmark %s\n\nClass: %s\n\nEvidence: %s\n", fixture.ID, fixture.Class, result.Evidence.SHA256)
	if !result.Passed {
		result.Error = "local fixture verification failed"
	}
	return result
}

func (r Runner) counters() TuningCounters {
	env := config.LoadEnv()
	counters := TuningCounters{Thresholds: Thresholds{env.ShellAutoBackgroundSeconds, env.ShellInlineOutputBytes, env.ShellHardOutputBytes, env.EventMirrorBatchSize, env.EventMirrorMaxAgeSeconds}}
	shell := tool.ShellLimitCounters()
	if r.ShellCounters != nil {
		shell = r.ShellCounters()
	}
	counters.Shell = ShellCounters{shell.AutoBackgrounded, shell.InlineOffloaded, shell.HardKilled, shell.StaleWarned, shell.ANSIBytesSaved}
	if r.MirrorCounters != nil {
		mirror := r.MirrorCounters()
		counters.Mirror = MirrorCounters{mirror.BatchesFlushed, mirror.EventsMirrored, mirror.BatchDrains, mirror.AgeDrains, mirror.TerminalDrains, mirror.LastFlushLatencyMS, mirror.MaxFlushLatencyMS, mirror.Errors}
	}
	return counters
}

func normalizeProviders(providers []string) []string {
	if len(providers) == 1 && providers[0] == "matrix" {
		return []string{"local", "deterministic"}
	}
	seen := map[string]bool{}
	var out []string
	for _, provider := range providers {
		for _, value := range strings.Split(provider, ",") {
			value = strings.TrimSpace(value)
			if value != "" && !seen[value] {
				seen[value] = true
				out = append(out, value)
			}
		}
	}
	sort.Strings(out)
	return out
}

func WriteSummary(out io.Writer, summary Summary, format string) error {
	switch format {
	case "json":
		return json.NewEncoder(out).Encode(summary)
	case "table":
		if _, err := fmt.Fprintln(out, "ID\tPROVIDER\tCLASS\tRESULT\tEVIDENCE\tREPORT"); err != nil {
			return err
		}
		for _, result := range summary.Results {
			if _, err := fmt.Fprintf(out, "%s\t%s\t%s\t%t\t%d\tgenerated\n", result.ID, result.Provider, result.Finding.Class, result.Passed, result.Evidence.Status); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(out, "tuning\tshell_inline_offloaded=%d\tevents_mirrored=%d\tthresholds=background:%ds inline:%d hard:%d mirror:%d/%ds\n", summary.Counters.Shell.InlineOffloaded, summary.Counters.Mirror.EventsMirrored, summary.Counters.Thresholds.ShellAutoBackgroundSeconds, summary.Counters.Thresholds.ShellInlineOutputBytes, summary.Counters.Thresholds.ShellHardOutputBytes, summary.Counters.Thresholds.MirrorBatchSize, summary.Counters.Thresholds.MirrorMaxAgeSeconds)
		return err
	default:
		return fmt.Errorf("invalid format %q (want table or json)", format)
	}
}

func main() {
	flags := flag.NewFlagSet("forge-bench", flag.ExitOnError)
	tier := flags.String("tier", "smoke", "smoke, core, or nightly")
	catalog := flags.String("catalog", filepath.Join("benchmarks", "catalog.json"), "catalog path")
	format := flags.String("format", "table", "table or json")
	provider := flags.String("provider", "local", "provider label, comma-separated matrix, or matrix")
	flags.Parse(os.Args[1:])
	summary, err := (Runner{CatalogPath: *catalog}).Run(*tier, []string{*provider})
	if err == nil {
		err = WriteSummary(os.Stdout, summary, *format)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge-bench:", err)
		os.Exit(1)
	}
}

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"forge/server"
)

// runRecipeSync implements the recipe-sync subcommand.
func runRecipeSync(args []string) int {
	fs := flag.NewFlagSet("recipe-sync", flag.ContinueOnError)
	source := fs.String("source", "all", "data source: kev, gtfobins, lolbas, or all")
	dryRun := fs.Bool("dry-run", false, "print actions without writing files")
	nucleiDir := fs.String("nuclei-dir", "", "path to nuclei templates repository (required for kev)")
	recipesDir := fs.String("recipes-dir", "", "output directory for generated recipes (required)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Validate source flag
	validSources := map[string]bool{"kev": true, "gtfobins": true, "lolbas": true, "all": true}
	if !validSources[*source] {
		fmt.Fprintf(os.Stderr, "recipe-sync: invalid source %q (must be kev, gtfobins, lolbas, or all)\n", *source)
		return 2
	}

	// Per-source recipe dirs: an explicit --recipes-dir overrides all;
	// otherwise each source writes to its own pack (KEV->cve-recipes,
	// GTFOBins->privesc-recipes, LOLBAS->lolbins-recipes).
	cveDir := *recipesDir
	privescDir := *recipesDir
	lolbinsDir := *recipesDir
	if *recipesDir == "" {
		root := bootRepoRoot()
		cveDir = filepath.Join(root, "skills", "cve-recipes", "recipes")
		privescDir = filepath.Join(root, "skills", "privesc-recipes", "recipes")
		lolbinsDir = filepath.Join(root, "skills", "lolbins-recipes", "recipes")
	}
	outputDir := cveDir

	// Ensure output dirs exist (not in dry-run)
	if !*dryRun {
		for _, d := range []string{cveDir, privescDir, lolbinsDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "recipe-sync: create recipes dir: %v\n", err)
				return 1
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var stats struct {
		kevGenerated      int
		gtfobinsGenerated int
		lolbasGenerated   int
		errors            []string
	}

	// Run KEV sync
	if *source == "kev" || *source == "all" {
		if *nucleiDir == "" && (*source == "kev" || *source == "all") {
			// Try default nuclei location
			root := bootRepoRoot()
			*nucleiDir = filepath.Join(root, ".forge_data", "nuclei-templates")
		}
		gen := server.NewRecipeGenerator(*nucleiDir, outputDir)
		gen.SetDryRun(*dryRun)
		n, err := gen.GenerateFromKEV(ctx)
		if err != nil {
			stats.errors = append(stats.errors, fmt.Sprintf("kev: %v", err))
		} else {
			stats.kevGenerated = n
		}
	}

	// Run GTFOBins sync
	if *source == "gtfobins" || *source == "all" {
		sync := server.NewGTFOBinsSync(privescDir)
		sync.SetDryRun(*dryRun)
		n, err := sync.Sync(ctx)
		if err != nil {
			stats.errors = append(stats.errors, fmt.Sprintf("gtfobins: %v", err))
		} else {
			stats.gtfobinsGenerated = n
		}
	}

	// Run LOLBAS sync
	if *source == "lolbas" || *source == "all" {
		sync := server.NewLOLBASSync(lolbinsDir)
		sync.SetDryRun(*dryRun)
		n, err := sync.Sync(ctx)
		if err != nil {
			stats.errors = append(stats.errors, fmt.Sprintf("lolbas: %v", err))
		} else {
			stats.lolbasGenerated = n
		}
	}

	// Print statistics
	fmt.Println("Recipe sync complete:")
	if *source == "kev" || *source == "all" {
		fmt.Printf("  KEV recipes:      %d generated\n", stats.kevGenerated)
	}
	if *source == "gtfobins" || *source == "all" {
		fmt.Printf("  GTFOBins recipes: %d generated\n", stats.gtfobinsGenerated)
	}
	if *source == "lolbas" || *source == "all" {
		fmt.Printf("  LOLBAS recipes:   %d generated\n", stats.lolbasGenerated)
	}
	if *dryRun {
		fmt.Println("  (dry-run: no files written)")
	}

	// Report errors
	if len(stats.errors) > 0 {
		fmt.Fprintf(os.Stderr, "Errors:\n")
		for _, e := range stats.errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return 1
	}

	return 0
}

// bootRepoRoot is defined in bootstrap.go; this is a local copy if needed.
// The build will link against the existing one.

// sourceFlag validates and normalizes the source flag.
func sourceFlag(s string) ([]string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "kev", "gtfobins", "lolbas", "all":
		return []string{s}, nil
	default:
		return nil, fmt.Errorf("invalid source %q", s)
	}
}

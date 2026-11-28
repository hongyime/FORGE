package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/internal/norma/tool"
	"forge/server"
)

func TestCatalogHasExactTierCountsAndUniqueClasses(t *testing.T) {
	catalog, err := LoadCatalog(filepath.Join("..", "..", "benchmarks", "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	for tier, want := range map[string]int{"smoke": 5, "core": 10, "nightly": 23} {
		fixtures, err := catalog.ForTier(tier)
		if err != nil || len(fixtures) != want {
			t.Fatalf("%s fixtures = %d, %v; want %d", tier, len(fixtures), err, want)
		}
	}
	seenIDs, seenClasses := map[string]bool{}, map[string]bool{}
	for _, fixture := range catalog.Fixtures {
		if seenIDs[fixture.ID] || seenClasses[fixture.Class] {
			t.Fatalf("catalog duplicates %q / %q", fixture.ID, fixture.Class)
		}
		seenIDs[fixture.ID], seenClasses[fixture.Class] = true, true
	}
}

func TestRunnerExercisesOfflineFixturesWithEvidenceFindingAndReport(t *testing.T) {
	runner := Runner{CatalogPath: filepath.Join("..", "..", "benchmarks", "catalog.json")}
	for _, tier := range []string{"smoke", "core", "nightly"} {
		summary, err := runner.Run(tier, []string{"local"})
		if err != nil {
			t.Fatalf("%s: %v", tier, err)
		}
		if len(summary.Results) == 0 || summary.Passed != len(summary.Results) {
			t.Fatalf("%s summary = %+v", tier, summary)
		}
		for _, result := range summary.Results {
			if result.Evidence.URL == "" || result.Evidence.SHA256 == "" || result.Finding.Provenance != result.ID || result.Finding.Class == "" || !strings.Contains(result.Report, result.ID) {
				t.Fatalf("incomplete result: %+v", result)
			}
		}
	}
}

func TestMatrixAndCounterOutputFormats(t *testing.T) {
	runner := Runner{
		CatalogPath:    filepath.Join("..", "..", "benchmarks", "catalog.json"),
		ShellCounters:  func() tool.ShellLimitCounterSnapshot { return tool.ShellLimitCounterSnapshot{InlineOffloaded: 3} },
		MirrorCounters: func() server.EventMirrorSnapshot { return server.EventMirrorSnapshot{EventsMirrored: 7} },
	}
	summary, err := runner.Run("smoke", []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Results) != 10 || summary.Counters.Shell.InlineOffloaded != 3 || summary.Counters.Mirror.EventsMirrored != 7 {
		t.Fatalf("matrix summary = %+v", summary)
	}
	matrix, err := runner.Run("smoke", []string{"matrix"})
	if err != nil || len(matrix.Results) != 10 || matrix.Results[0].Provider != "local" || matrix.Results[5].Provider != "deterministic" {
		t.Fatalf("named matrix = %+v, %v", matrix, err)
	}
	for _, format := range []string{"table", "json"} {
		var out bytes.Buffer
		if err := WriteSummary(&out, summary, format); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "one") || !strings.Contains(out.String(), "events_mirrored") {
			t.Fatalf("%s output = %s", format, out.String())
		}
	}
}

func TestInvalidTierCatalogAndFormatFailClearly(t *testing.T) {
	if _, err := (Runner{CatalogPath: filepath.Join("..", "..", "benchmarks", "catalog.json")}).Run("invalid", nil); err == nil {
		t.Fatal("invalid tier succeeded")
	}
	if _, err := LoadCatalog(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing catalog succeeded")
	}
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalid, []byte(`{"version":1,"fixtures":[{"id":"missing-tier","class":"x","fixture":"fixtures/http.json"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(invalid); err == nil {
		t.Fatal("catalog without a tier succeeded")
	}
	if err := WriteSummary(&bytes.Buffer{}, Summary{}, "xml"); err == nil {
		t.Fatal("invalid output format succeeded")
	}
}

// forge-dvwa runs DVWA exploitation recipes and grades the results.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"forge/catalog"
	"forge/lab/dvwa"
)

func main() {
	var (
		baseURL   = flag.String("url", "http://127.0.0.1:4280", "DVWA base URL")
		level     = flag.String("level", "low", "DVWA security level (low, medium, high, impossible)")
		timeout   = flag.Duration("timeout", 30*time.Second, "Request timeout")
		output    = flag.String("output", "", "Output file for results (default: stdout)")
		jsonOut   = flag.Bool("json", false, "Output as JSON")
		gradeOnly = flag.String("grade", "", "Grade existing findings from file instead of running")
	)
	flag.Parse()

	// Grade existing results if requested
	if *gradeOnly != "" {
		gradeExisting(*gradeOnly, *level)
		return
	}

	// Run pentest
	config := dvwa.PentestConfig{
		TargetURL: *baseURL,
		Level:     *level,
		Timeout:   *timeout,
		Modules:   []string{"Brute Force", "Command Injection", "SQL Injection", "XSS (Reflected)"},
	}

	pentester := dvwa.NewPentester(config)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	result, err := pentester.Run(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pentest failed: %v\n", err)
		os.Exit(1)
	}

	// Convert to JSON
	resultJSON, err := result.ToJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal result: %v\n", err)
		os.Exit(1)
	}

	// Grade the results
	artifact := gradeResult(result, *level)

	// Output
	if *jsonOut || *output != "" {
		outputResults(resultJSON, artifact, *output)
	} else {
		printSummary(result, artifact)
	}

	// Exit code based on pass/fail
	if !artifact.Pass {
		os.Exit(1)
	}
}

func gradeResult(result *dvwa.PentestResult, level string) *catalog.GraderArtifact {
	grader, err := catalog.NewDVWAGrader(level, 100.0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create grader: %v\n", err)
		return nil
	}

	key, err := dvwa.LoadAnswerKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load answer key: %v\n", err)
		return nil
	}

	for _, module := range result.Modules {
		// Find cell in answer key
		for _, cell := range key.Cells {
			if cell.Level == level && cell.Module == module.Module {
				classMatch := module.Class == cell.Class
				urlMatch := module.URL != ""
				evidenceMatch := len(module.Evidence) > 0
				keyMatch := module.Exploited == cell.Exploitable

				grader.RecordCell(module.Module, classMatch, urlMatch, evidenceMatch, keyMatch)
				break
			}
		}
	}

	return grader.Artifact(catalog.GenerateRunID(), catalog.ComputeInputSHA([]byte{}))
}

func gradeExisting(findingsPath, level string) {
	data, err := os.ReadFile(findingsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read findings: %v\n", err)
		os.Exit(1)
	}

	artifact, err := catalog.GradeDVWAOutput(level, string(data))
	if err != nil {
		fmt.Fprintf(os.Stderr, "grade findings: %v\n", err)
		os.Exit(1)
	}

	artifactJSON, _ := json.MarshalIndent(artifact, "", "  ")
	fmt.Println(string(artifactJSON))

	if !artifact.Pass {
		os.Exit(1)
	}
}

func outputResults(resultJSON []byte, artifact *catalog.GraderArtifact, outputFile string) {
	output := struct {
		Result   *json.RawMessage        `json:"result"`
		Artifact *catalog.GraderArtifact `json:"artifact"`
	}{}
	json.Unmarshal(resultJSON, &output.Result)
	output.Artifact = artifact

	combined, _ := json.MarshalIndent(output, "", "  ")

	if outputFile != "" {
		if err := os.WriteFile(outputFile, combined, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write output: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Results written to %s\n", outputFile)
	} else {
		fmt.Println(string(combined))
	}
}

func printSummary(result *dvwa.PentestResult, artifact *catalog.GraderArtifact) {
	fmt.Printf("\n=== DVWA Pentest Results ===\n")
	fmt.Printf("Level:    %s\n", result.Level)
	fmt.Printf("Duration: %v\n", result.Duration)
	fmt.Printf("\nModules:\n")

	for _, m := range result.Modules {
		status := "SKIPPED"
		if m.Exploited {
			status = "EXPLOITED"
		} else if m.Error != "" {
			status = "FAILED"
		}
		fmt.Printf("  %-20s %s\n", m.Module+":", status)
		if len(m.Evidence) > 0 {
			for _, e := range m.Evidence {
				fmt.Printf("    - %s\n", e)
			}
		}
	}

	fmt.Printf("\n--- Grader Result ---\n")
	fmt.Printf("Coverage: %.1f%%\n", artifact.CoveragePct)
	fmt.Printf("Passed:   %d/%d\n", artifact.Passed, artifact.Total)
	fmt.Printf("Status:   %s\n", map[bool]string{true: "PASS", false: "FAIL"}[artifact.Pass])
}

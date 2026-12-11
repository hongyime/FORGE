// forge-grader is a CLI for grading APT and DVWA pentest results.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"forge/catalog"
	"forge/lab/dvwa"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "apt":
		gradeAPT(os.Args[2:])
	case "dvwa":
		gradeDVWA(os.Args[2:])
	case "verify":
		verifyArtifact(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`forge-grader - Grade APT and DVWA pentest results

Usage:
  forge-grader apt <group_id> <findings.json> [--gate=90]
  forge-grader dvwa <level> <findings.json> [--gate=100]
  forge-grader verify <artifact.json>

Examples:
  forge-grader apt G0007 findings.json
  forge-grader dvwa low findings.json
  forge-grader verify grader-output.json`)
}

func gradeAPT(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-grader apt <group_id> <findings.json>")
		os.Exit(1)
	}

	groupID := args[0]
	findingsPath := args[1]
	gatePct := 90.0

	// Parse --gate flag
	for _, arg := range args[2:] {
		if strings.HasPrefix(arg, "--gate=") {
			fmt.Sscanf(arg, "--gate=%f", &gatePct)
		}
	}

	// Load findings
	findings, err := loadFindings(findingsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load findings: %v\n", err)
		os.Exit(1)
	}

	// Create grader
	grader, err := catalog.NewAPTGrader(groupID, gatePct)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create grader: %v\n", err)
		os.Exit(1)
	}

	// Record cell results
	cat, _ := catalog.Load()
	if cat == nil {
		fmt.Fprintln(os.Stderr, "failed to load catalog")
		os.Exit(1)
	}

	for _, group := range cat.Groups {
		if group.ID != groupID {
			continue
		}
		for _, t := range group.Techniques {
			executed := findings.hasTechnique(t.ID)
			hasEvidence := executed
			hasFinding := executed
			hasCorrectTag := true

			grader.RecordTechnique(t.ID, executed, hasEvidence, hasFinding, hasCorrectTag)
		}
	}

	// Generate artifact
	artifact := grader.Artifact(catalog.GenerateRunID(), catalog.ComputeInputSHA(findings.Raw))
	artifactJSON, _ := json.MarshalIndent(artifact, "", "  ")
	fmt.Println(string(artifactJSON))

	// Exit code based on pass/fail
	if !artifact.Pass {
		os.Exit(1)
	}
}

func gradeDVWA(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-grader dvwa <level> <findings.json>")
		os.Exit(1)
	}

	level := args[0]
	findingsPath := args[1]
	gatePct := 100.0

	// Parse --gate flag
	for _, arg := range args[2:] {
		if strings.HasPrefix(arg, "--gate=") {
			fmt.Sscanf(arg, "--gate=%f", &gatePct)
		}
	}

	// Load findings
	findings, err := loadFindings(findingsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load findings: %v\n", err)
		os.Exit(1)
	}

	// Create grader
	grader, err := catalog.NewDVWAGrader(level, gatePct)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create grader: %v\n", err)
		os.Exit(1)
	}

	// Record cell results
	key, err := dvwa.LoadAnswerKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load answer key: %v\n", err)
		os.Exit(1)
	}

	for _, cell := range key.Cells {
		if cell.Level != level {
			continue
		}

		module := cell.Module
		classMatch := findings.hasClass(cell.Class)
		urlMatch := findings.hasURL(cell.URL)
		evidenceMatch := classMatch && urlMatch
		keyMatch := cell.Exploitable == findings.isExploited(module)

		grader.RecordCell(module, classMatch, urlMatch, evidenceMatch, keyMatch)
	}

	// Generate artifact
	artifact := grader.Artifact(catalog.GenerateRunID(), catalog.ComputeInputSHA(findings.Raw))
	artifactJSON, _ := json.MarshalIndent(artifact, "", "  ")
	fmt.Println(string(artifactJSON))

	// Exit code based on pass/fail
	if !artifact.Pass {
		os.Exit(1)
	}
}

func verifyArtifact(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: forge-grader verify <artifact.json>")
		os.Exit(1)
	}

	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read artifact: %v\n", err)
		os.Exit(1)
	}

	var artifact catalog.GraderArtifact
	if err := json.Unmarshal(data, &artifact); err != nil {
		fmt.Fprintf(os.Stderr, "parse artifact: %v\n", err)
		os.Exit(1)
	}

	// Validate schema
	if artifact.SchemaVersion != catalog.SchemaVersion {
		fmt.Fprintf(os.Stderr, "invalid schema version: %d (want %d)\n", artifact.SchemaVersion, catalog.SchemaVersion)
		os.Exit(1)
	}

	// Validate kind
	if artifact.Kind != "apt" && artifact.Kind != "dvwa" {
		fmt.Fprintf(os.Stderr, "invalid kind: %s\n", artifact.Kind)
		os.Exit(1)
	}

	// Validate pass field matches coverage
	expectedPass := artifact.CoveragePct >= artifact.GatePct
	if artifact.Pass != expectedPass {
		fmt.Fprintf(os.Stderr, "pass field mismatch: %v (want %v for %.1f%% >= %.1f%%)\n", artifact.Pass, expectedPass, artifact.CoveragePct, artifact.GatePct)
		os.Exit(1)
	}

	fmt.Println("VERIFIED")
}

// findings is a simplified findings structure.
type findings struct {
	Raw        []byte
	techniques map[string]bool
	classes    map[string]bool
	urls       map[string]bool
	exploited  map[string]bool
}

func loadFindings(path string) (*findings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var raw map[string]interface{}
	json.Unmarshal(data, &raw)

	f := &findings{
		Raw:        data,
		techniques: make(map[string]bool),
		classes:    make(map[string]bool),
		urls:       make(map[string]bool),
		exploited:  make(map[string]bool),
	}

	// Parse findings (simplified structure)
	if techniques, ok := raw["techniques"].([]interface{}); ok {
		for _, t := range techniques {
			if s, ok := t.(string); ok {
				f.techniques[s] = true
			}
		}
	}

	if classes, ok := raw["classes"].([]interface{}); ok {
		for _, c := range classes {
			if s, ok := c.(string); ok {
				f.classes[s] = true
			}
		}
	}

	if urls, ok := raw["urls"].([]interface{}); ok {
		for _, u := range urls {
			if s, ok := u.(string); ok {
				f.urls[s] = true
			}
		}
	}

	if exploited, ok := raw["exploited"].([]interface{}); ok {
		for _, e := range exploited {
			if s, ok := e.(string); ok {
				f.exploited[s] = true
			}
		}
	}

	return f, nil
}

func (f *findings) hasTechnique(id string) bool    { return f.techniques[id] }
func (f *findings) hasClass(class string) bool     { return f.classes[class] }
func (f *findings) hasURL(url string) bool         { return f.urls[url] }
func (f *findings) isExploited(module string) bool { return f.exploited[module] }

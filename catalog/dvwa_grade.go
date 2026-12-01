package catalog

import (
	"fmt"
	"strings"

	"forge/lab/dvwa"
)

// GradeDVWAOutput grades DVWA recipe output against expected results.
// This is the bridge between recipe execution output and the grader.
func GradeDVWAOutput(level, output string) (*GraderArtifact, error) {
	grader, err := NewDVWAGrader(level, 100.0)
	if err != nil {
		return nil, fmt.Errorf("create grader: %w", err)
	}

	findings := dvwa.ParseEvidence(output)
	key, err := dvwa.LoadAnswerKey()
	if err != nil {
		return nil, fmt.Errorf("load answer key: %w", err)
	}

	// Build expected map from answer key for this level
	expected := make(map[string]bool)
	for _, cell := range key.Cells {
		if cell.Level == level {
			// Map module names to recipe IDs
			recipeID := moduleToRecipeID(cell.Module)
			if recipeID != "" {
				expected[recipeID] = cell.Exploitable
			}
		}
	}

	// Grade findings against expected
	results := dvwa.GradeEvidence(findings, expected)

	// Record results into grader
	for _, r := range results {
		// Map recipe ID back to module name
		module := recipeIDToModule(r.Recipe)
		if module == "" {
			continue
		}

		// Check if this is a module we track
		classMatch := r.Actual == r.Expected
		urlMatch := true // URL matching happens at execution time
		evidenceMatch := r.Actual
		keyMatch := r.Actual == expected[r.Recipe]

		if err := grader.RecordCell(module, classMatch, urlMatch, evidenceMatch, keyMatch); err != nil {
			// Module not in this level, skip
			continue
		}
	}

	return grader.Artifact(GenerateRunID(), ComputeInputSHA([]byte(output))), nil
}

// moduleToRecipeID maps DVWA module names to recipe IDs.
func moduleToRecipeID(module string) string {
	switch strings.ToLower(module) {
	case "sql injection", "sql injection (blind)":
		return "dvwa-sqli"
	case "command injection":
		return "dvwa-cmdi"
	case "xss (reflected)":
		return "dvwa-xss-reflected"
	case "brute force":
		return "dvwa-bruteforce"
	default:
		return ""
	}
}

// recipeIDToModule maps recipe IDs back to DVWA module names.
func recipeIDToModule(recipeID string) string {
	switch recipeID {
	case "dvwa-sqli":
		return "SQL Injection"
	case "dvwa-cmdi":
		return "Command Injection"
	case "dvwa-xss-reflected":
		return "XSS (Reflected)"
	case "dvwa-bruteforce":
		return "Brute Force"
	default:
		return ""
	}
}

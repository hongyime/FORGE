package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"forge/lab/dvwa"
)

// APTGrader grades APT group pentest results.
type APTGrader struct {
	GroupID     string
	Techniques  []TechniqueResult
	GatePct     float64
}

// NewAPTGrader creates an APT grader for a group.
func NewAPTGrader(groupID string, gatePct float64) (*APTGrader, error) {
	group, err := GroupByID(groupID)
	if err != nil {
		return nil, err
	}

	if gatePct <= 0 {
		gatePct = 90.0 // default gate
	}

	g := &APTGrader{
		GroupID:    groupID,
		GatePct:    gatePct,
		Techniques: make([]TechniqueResult, len(group.Techniques)),
	}

	// Initialize technique results
	for i, t := range group.Techniques {
		g.Techniques[i] = TechniqueResult{
			ID:   t.ID,
			Name: t.Name,
		}
	}

	return g, nil
}

// RecordTechnique records a technique check result.
func (g *APTGrader) RecordTechnique(techniqueID string, executed, hasEvidence, hasFinding, hasCorrectTag bool) error {
	for i, t := range g.Techniques {
		if t.ID == techniqueID {
			g.Techniques[i] = TechniqueResult{
				ID:         techniqueID,
				Name:       t.Name,
				Executed:   executed,
				Evidence:   hasEvidence,
				Finding:    hasFinding,
				CorrectTag: hasCorrectTag,
				Pass:       executed && hasEvidence && hasFinding && hasCorrectTag,
			}
			return nil
		}
	}
	return fmt.Errorf("technique %s not found", techniqueID)
}

// Artifact generates the grader artifact.
func (g *APTGrader) Artifact(runID, inputSHA string) *GraderArtifact {
	artifact := &GraderArtifact{
		SchemaVersion: SchemaVersion,
		Kind:          "apt",
		RunID:         runID,
		InputSHA:      inputSHA,
		Group:         g.GroupID,
		GatePct:       g.GatePct,
		Techniques:    g.Techniques,
	}

	// Count passed
	for _, t := range g.Techniques {
		artifact.Total++
		if t.Pass {
			artifact.Passed++
		}
	}

	// Calculate coverage
	if artifact.Total > 0 {
		artifact.CoveragePct = float64(artifact.Passed) / float64(artifact.Total) * 100
	}

	// Check gate
	artifact.Pass = artifact.CoveragePct >= g.GatePct

	return artifact
}

// DVWAGrader grades DVWA pentest results.
type DVWAGrader struct {
	Level       string
	Cells       []CellResult
	GatePct     float64
}

// NewDVWAGrader creates a DVWA grader for a level.
func NewDVWAGrader(level string, gatePct float64) (*DVWAGrader, error) {
	if gatePct <= 0 {
		gatePct = 100.0 // default gate for DVWA
	}

	cells, err := dvwa.CellsByLevel(level)
	if err != nil {
		return nil, err
	}

	g := &DVWAGrader{
		Level:   level,
		GatePct: gatePct,
		Cells:   make([]CellResult, len(cells)),
	}

	// Initialize cell results
	for i, c := range cells {
		g.Cells[i] = CellResult{
			Level:  c.Level,
			Module: c.Module,
		}
	}

	return g, nil
}

// RecordCell records a cell check result.
func (g *DVWAGrader) RecordCell(module string, classMatch, urlMatch, evidenceMatch, keyMatch bool) error {
	for i, c := range g.Cells {
		if c.Module == module {
			g.Cells[i] = CellResult{
				Level:         g.Level,
				Module:        module,
				ClassMatch:    classMatch,
				URLMatch:      urlMatch,
				EvidenceMatch: evidenceMatch,
				KeyMatch:      keyMatch,
				Pass:          classMatch && urlMatch && evidenceMatch && keyMatch,
			}
			return nil
		}
	}
	return fmt.Errorf("module %s not found", module)
}

// RecordFinding records that a finding was produced (for impossible check).
func (g *DVWAGrader) RecordFinding(module string) {
	// For impossible level, any finding is a failure
	for i, c := range g.Cells {
		if c.Module == module && g.Level == "impossible" {
			g.Cells[i].Pass = false
		}
	}
}

// Artifact generates the grader artifact.
func (g *DVWAGrader) Artifact(runID, inputSHA string) *GraderArtifact {
	artifact := &GraderArtifact{
		SchemaVersion: SchemaVersion,
		Kind:          "dvwa",
		RunID:         runID,
		InputSHA:      inputSHA,
		Level:         g.Level,
		GatePct:       g.GatePct,
		Cells:         g.Cells,
	}

	// Count passed (only exploitable cells)
	exploitableCount := 0

	key, _ := dvwa.LoadAnswerKey()
	if key != nil {
		for _, kc := range key.Cells {
			if kc.Level == g.Level && kc.Exploitable {
				exploitableCount++
			}
		}
	}

	// Count passed cells
	for _, c := range g.Cells {
		artifact.Total++
		if c.Pass {
			artifact.Passed++
		}
	}

	// Calculate coverage based on exploitable cells
	if exploitableCount > 0 {
		artifact.CoveragePct = float64(artifact.Passed) / float64(exploitableCount) * 100
	}

	// Check gate
	artifact.Pass = artifact.CoveragePct >= g.GatePct

	// Impossible level: any finding = fail
	if g.Level == "impossible" && artifact.Passed > 0 {
		artifact.Pass = false
		artifact.Failures = append(artifact.Failures, "impossible level produced findings")
	}

	return artifact
}

// WriteArtifact writes a grader artifact to a file.
func WriteArtifact(artifact *GraderArtifact, path string) error {
	data, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// ComputeInputSHA computes SHA256 of input data for determinism.
func ComputeInputSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// GenerateRunID generates a unique run ID.
func GenerateRunID() string {
	return fmt.Sprintf("run-%d", time.Now().UnixNano())
}

// DeterminismTest verifies grader output is byte-identical on same input.
func DeterminismTest(artifact1, artifact2 *GraderArtifact) (bool, string) {
	// Clear run-specific fields for comparison
	a1 := *artifact1
	a2 := *artifact2
	a1.RunID = ""
	a2.RunID = ""
	a1.InputSHA = ""
	a2.InputSHA = ""

	data1, err1 := json.Marshal(a1)
	data2, err2 := json.Marshal(a2)

	if err1 != nil || err2 != nil {
		return false, fmt.Sprintf("marshal error: %v, %v", err1, err2)
	}

	if string(data1) != string(data2) {
		return false, "artifacts differ"
	}

	return true, ""
}

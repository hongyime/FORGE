package catalog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Schema version for compatibility checks.
const SchemaVersion = 1

// APTGroup represents a threat actor group with associated techniques.
type APTGroup struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Aliases     []string    `json:"aliases,omitempty"`
	Description string      `json:"description"`
	Techniques  []Technique `json:"techniques"`
	Atomics     []string    `json:"atomics,omitempty"` // Atomic Red Team test IDs
}

// Technique represents a MITRE ATT&CK technique.
type Technique struct {
	ID     string `json:"id"`
	Tactic string `json:"tactic"`
	Name   string `json:"name"`
}

// Catalog is the top-level APT/TTP catalog structure.
type Catalog struct {
	SchemaVersion       int        `json:"schema_version"`
	Source              string     `json:"source"`
	GeneratedAt         string     `json:"generated_at"`
	Groups              []APTGroup `json:"groups"`
	ProvenanceAllowlist []string   `json:"provenance_allowlist"`
	RiskDenylist        []string   `json:"risk_denylist"`
}

// GraderArtifact is the deterministic output from a grader run.
type GraderArtifact struct {
	SchemaVersion int               `json:"schema_version"`
	Kind          string            `json:"kind"` // "apt" or "dvwa"
	RunID         string            `json:"run_id"`
	InputSHA      string            `json:"input_sha"`
	Group         string            `json:"group,omitempty"` // For APT
	Level         string            `json:"level,omitempty"` // For DVWA
	Total         int               `json:"total"`
	Passed        int               `json:"passed"`
	CoveragePct   float64           `json:"coverage_pct"`
	GatePct       float64           `json:"gate_pct"`
	Pass          bool              `json:"pass"`
	Techniques    []TechniqueResult `json:"techniques,omitempty"`
	Cells         []CellResult      `json:"cells,omitempty"`
	Failures      []string          `json:"failures,omitempty"`
}

// TechniqueResult is a single technique check result.
type TechniqueResult struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Executed   bool   `json:"executed"`
	Evidence   bool   `json:"evidence"`
	Finding    bool   `json:"finding"`
	CorrectTag bool   `json:"correct_tag"`
	Pass       bool   `json:"pass"`
}

// CellResult is a single DVWA cell result.
type CellResult struct {
	Level         string `json:"level"`
	Module        string `json:"module"`
	ClassMatch    bool   `json:"class_match"`
	URLMatch      bool   `json:"url_match"`
	EvidenceMatch bool   `json:"evidence_match"`
	KeyMatch      bool   `json:"key_match"`
	Pass          bool   `json:"pass"`
}

var (
	catalogOnce sync.Once
	catalogData *Catalog
	catalogErr  error
)

// Load reads the APT catalog from embedded or file data.
func Load() (*Catalog, error) {
	catalogOnce.Do(func() {
		// Try embedded path first, then various locations
		paths := []string{
			"catalog/apt_groups.json",
			"../catalog/apt_groups.json",
			"../../catalog/apt_groups.json",
			filepath.Join("catalog", "apt_groups.json"),
		}

		// Also try from project root
		if cwd, err := os.Getwd(); err == nil {
			paths = append(paths, filepath.Join(cwd, "catalog", "apt_groups.json"))
			paths = append(paths, filepath.Join(filepath.Dir(cwd), "catalog", "apt_groups.json"))
		}

		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}

			var cat Catalog
			if err := json.Unmarshal(data, &cat); err != nil {
				catalogErr = fmt.Errorf("catalog: unmarshal %s: %w", p, err)
				return
			}

			if err := Validate(&cat); err != nil {
				catalogErr = fmt.Errorf("catalog: validation failed: %w", err)
				return
			}

			catalogData = &cat
			return
		}

		catalogErr = fmt.Errorf("catalog: apt_groups.json not found")
	})

	return catalogData, catalogErr
}

// Validate checks catalog schema and content.
func Validate(cat *Catalog) error {
	if cat == nil {
		return fmt.Errorf("nil catalog")
	}

	if cat.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema version %d (want %d)", cat.SchemaVersion, SchemaVersion)
	}

	if len(cat.Groups) == 0 {
		return fmt.Errorf("no groups in catalog")
	}

	seenGroups := make(map[string]bool)
	seenTechniques := make(map[string]bool)

	for _, g := range cat.Groups {
		if g.ID == "" {
			return fmt.Errorf("group missing ID")
		}
		if g.Name == "" {
			return fmt.Errorf("group %s missing name", g.ID)
		}
		if seenGroups[g.ID] {
			return fmt.Errorf("duplicate group ID %s", g.ID)
		}
		seenGroups[g.ID] = true

		for _, t := range g.Techniques {
			if t.ID == "" {
				return fmt.Errorf("group %s has technique missing ID", g.ID)
			}
			if t.Tactic == "" {
				return fmt.Errorf("group %s technique %s missing tactic", g.ID, t.ID)
			}
			seenTechniques[t.ID] = true
		}
	}

	return nil
}

// RankByTechniqueCount returns groups sorted by technique count (descending).
func RankByTechniqueCount(groups []APTGroup) []APTGroup {
	ranked := make([]APTGroup, len(groups))
	copy(ranked, groups)

	sort.Slice(ranked, func(i, j int) bool {
		return len(ranked[i].Techniques) > len(ranked[j].Techniques)
	})

	return ranked
}

// GroupByID returns a group by its MITRE ID.
func GroupByID(id string) (*APTGroup, error) {
	cat, err := Load()
	if err != nil {
		return nil, err
	}

	for _, g := range cat.Groups {
		if g.ID == id {
			return &g, nil
		}
	}

	return nil, fmt.Errorf("group %s not found", id)
}

// AllGroups returns all APT groups.
func AllGroups() ([]APTGroup, error) {
	cat, err := Load()
	if err != nil {
		return nil, err
	}
	return cat.Groups, nil
}

// ProvenanceAllowed checks if a source is in the allowlist.
func ProvenanceAllowed(source string) (bool, error) {
	cat, err := Load()
	if err != nil {
		return false, err
	}

	for _, allowed := range cat.ProvenanceAllowlist {
		if allowed == source {
			return true, nil
		}
	}
	return false, nil
}

// RiskDenied checks if a technique type is in the risk denylist.
func RiskDenied(riskType string) (bool, error) {
	cat, err := Load()
	if err != nil {
		return false, err
	}

	for _, denied := range cat.RiskDenylist {
		if denied == riskType {
			return true, nil
		}
	}
	return false, nil
}

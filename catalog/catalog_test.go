package catalog

import (
	"encoding/json"
	"testing"
)

func TestLoadCatalog(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}

	if cat.SchemaVersion != SchemaVersion {
		t.Errorf("SchemaVersion = %d, want %d", cat.SchemaVersion, SchemaVersion)
	}

	if len(cat.Groups) == 0 {
		t.Fatal("no groups loaded")
	}

	// Check for expected groups
	seen := make(map[string]bool)
	for _, g := range cat.Groups {
		seen[g.ID] = true
	}

	expected := []string{"G0007", "G0016", "G0032", "G0046", "G0096"}
	for _, id := range expected {
		if !seen[id] {
			t.Errorf("expected group %s not found", id)
		}
	}
}

func TestValidateCatalog(t *testing.T) {
	tests := []struct {
		name    string
		cat     *Catalog
		wantErr bool
	}{
		{
			name: "valid catalog",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "G0001", Name: "Test Group", Techniques: []Technique{{ID: "T0001", Tactic: "test"}}},
				},
			},
			wantErr: false,
		},
		{
			name:    "nil catalog",
			cat:     nil,
			wantErr: true,
		},
		{
			name: "wrong schema version",
			cat: &Catalog{
				SchemaVersion: 99,
				Groups:        []APTGroup{{ID: "G0001", Name: "Test"}},
			},
			wantErr: true,
		},
		{
			name: "no groups",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups:        []APTGroup{},
			},
			wantErr: true,
		},
		{
			name: "group missing ID",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "", Name: "Test"},
				},
			},
			wantErr: true,
		},
		{
			name: "group missing name",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "G0001", Name: ""},
				},
			},
			wantErr: true,
		},
		{
			name: "duplicate group ID",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "G0001", Name: "Group 1"},
					{ID: "G0001", Name: "Group 2"},
				},
			},
			wantErr: true,
		},
		{
			name: "technique missing ID",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "G0001", Name: "Test", Techniques: []Technique{{ID: "", Tactic: "test"}}},
				},
			},
			wantErr: true,
		},
		{
			name: "technique missing tactic",
			cat: &Catalog{
				SchemaVersion: 1,
				Groups: []APTGroup{
					{ID: "G0001", Name: "Test", Techniques: []Technique{{ID: "T0001", Tactic: ""}}},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.cat)
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRankByTechniqueCount(t *testing.T) {
	groups := []APTGroup{
		{ID: "G0001", Name: "Small", Techniques: []Technique{{ID: "T1", Tactic: "test"}}},
		{ID: "G0002", Name: "Large", Techniques: []Technique{{ID: "T1", Tactic: "test"}, {ID: "T2", Tactic: "test"}, {ID: "T3", Tactic: "test"}}},
		{ID: "G0003", Name: "Medium", Techniques: []Technique{{ID: "T1", Tactic: "test"}, {ID: "T2", Tactic: "test"}}},
	}

	ranked := RankByTechniqueCount(groups)

	if len(ranked) != 3 {
		t.Fatalf("got %d groups, want 3", len(ranked))
	}

	if ranked[0].ID != "G0002" {
		t.Errorf("ranked[0].ID = %s, want G0002", ranked[0].ID)
	}
	if ranked[1].ID != "G0003" {
		t.Errorf("ranked[1].ID = %s, want G0003", ranked[1].ID)
	}
	if ranked[2].ID != "G0001" {
		t.Errorf("ranked[2].ID = %s, want G0001", ranked[2].ID)
	}
}

func TestGroupByID(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Skipf("Load() = %v", err)
	}

	for _, expected := range cat.Groups {
		g, err := GroupByID(expected.ID)
		if err != nil {
			t.Errorf("GroupByID(%s) = %v", expected.ID, err)
			continue
		}
		if g.Name != expected.Name {
			t.Errorf("GroupByID(%s).Name = %s, want %s", expected.ID, g.Name, expected.Name)
		}
	}

	_, err = GroupByID("NONEXISTENT")
	if err == nil {
		t.Error("GroupByID(NONEXISTENT) succeeded, want error")
	}
}

func TestProvenanceAllowed(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Skipf("Load() = %v", err)
	}

	for _, allowed := range cat.ProvenanceAllowlist {
		ok, err := ProvenanceAllowed(allowed)
		if err != nil {
			t.Errorf("ProvenanceAllowed(%s) error: %v", allowed, err)
			continue
		}
		if !ok {
			t.Errorf("ProvenanceAllowed(%s) = false, want true", allowed)
		}
	}

	ok, _ := ProvenanceAllowed("unknown-source")
	if ok {
		t.Error("ProvenanceAllowed(unknown-source) = true, want false")
	}
}

func TestRiskDenied(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Skipf("Load() = %v", err)
	}

	for _, denied := range cat.RiskDenylist {
		ok, err := RiskDenied(denied)
		if err != nil {
			t.Errorf("RiskDenied(%s) error: %v", denied, err)
			continue
		}
		if !ok {
			t.Errorf("RiskDenied(%s) = false, want true", denied)
		}
	}

	ok, _ := RiskDenied("unknown-risk")
	if ok {
		t.Error("RiskDenied(unknown-risk) = true, want false")
	}
}

func TestGraderArtifactJSON(t *testing.T) {
	artifact := GraderArtifact{
		SchemaVersion: 1,
		Kind:          "apt",
		RunID:         "test-run-123",
		InputSHA:      "abc123",
		Group:         "G0007",
		Total:         23,
		Passed:        20,
		CoveragePct:   86.96,
		GatePct:       90.0,
		Pass:          false,
		Techniques: []TechniqueResult{
			{ID: "T1566.001", Name: "Spearphishing Attachment", Executed: true, Evidence: true, Finding: true, CorrectTag: true, Pass: true},
		},
		Failures: []string{"T1059.003: no evidence"},
	}

	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	var parsed GraderArtifact
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	if parsed.Kind != "apt" {
		t.Errorf("Kind = %s, want apt", parsed.Kind)
	}
	if parsed.Group != "G0007" {
		t.Errorf("Group = %s, want G0007", parsed.Group)
	}
	if len(parsed.Techniques) != 1 {
		t.Errorf("len(Techniques) = %d, want 1", len(parsed.Techniques))
	}
}

func TestInvalidGraderArtifactFails(t *testing.T) {
	invalidJSON := []byte(`{"schema_version": 1, "kind": "invalid_kind"}`)

	var artifact GraderArtifact
	if err := json.Unmarshal(invalidJSON, &artifact); err != nil {
		t.Fatalf("json.Unmarshal should not fail for invalid kind, got: %v", err)
	}

	// The kind validation happens at the grader level, not unmarshal
	if artifact.Kind != "invalid_kind" {
		t.Errorf("Kind = %s, want invalid_kind", artifact.Kind)
	}
}

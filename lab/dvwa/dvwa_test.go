package dvwa

import (
	"testing"
)

func TestLoadAnswerKey(t *testing.T) {
	key, err := LoadAnswerKey()
	if err != nil {
		t.Fatalf("LoadAnswerKey() = %v", err)
	}

	if len(key.Levels) != 4 {
		t.Errorf("Levels = %d, want 4", len(key.Levels))
	}

	if len(key.Modules) != 14 {
		t.Errorf("Modules = %d, want 14", len(key.Modules))
	}

	if len(key.Cells) != 56 {
		t.Errorf("Cells = %d, want 56", len(key.Cells))
	}
}

func TestValidateAnswerKey(t *testing.T) {
	tests := []struct {
		name    string
		key     *AnswerKey
		wantErr bool
	}{
		{
			name: "valid key",
			key: func() *AnswerKey {
				key := &AnswerKey{
					Levels:  []string{"low", "medium", "high", "impossible"},
					Modules: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"},
					Cells:   make([]Cell, 0, 56),
				}
				for _, level := range key.Levels {
					for _, module := range key.Modules {
						key.Cells = append(key.Cells, Cell{Level: level, Module: module})
					}
				}
				return key
			}(),
			wantErr: false,
		},
		{
			name:    "nil key",
			key:     nil,
			wantErr: true,
		},
		{
			name: "wrong level count",
			key: &AnswerKey{
				Levels:  []string{"low", "medium"},
				Modules: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"},
				Cells:   make([]Cell, 28),
			},
			wantErr: true,
		},
		{
			name: "wrong module count",
			key: &AnswerKey{
				Levels:  []string{"low", "medium", "high", "impossible"},
				Modules: []string{"a", "b"},
				Cells:   make([]Cell, 8),
			},
			wantErr: true,
		},
		{
			name: "wrong cell count",
			key: &AnswerKey{
				Levels:  []string{"low", "medium", "high", "impossible"},
				Modules: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"},
				Cells:   make([]Cell, 50),
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAnswerKey(tt.key)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAnswerKey() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCellsByLevel(t *testing.T) {
	key, err := LoadAnswerKey()
	if err != nil {
		t.Skipf("LoadAnswerKey() = %v", err)
	}

	for _, level := range key.Levels {
		t.Run(level, func(t *testing.T) {
			cells, err := CellsByLevel(level)
			if err != nil {
				t.Fatalf("CellsByLevel(%s) = %v", level, err)
			}

			if len(cells) != 14 {
				t.Errorf("CellsByLevel(%s) = %d cells, want 14", level, len(cells))
			}

			for _, c := range cells {
				if c.Level != level {
					t.Errorf("Cell level = %s, want %s", c.Level, level)
				}
			}
		})
	}
}

func TestExploitableCells(t *testing.T) {
	tests := []struct {
		level          string
		minExploitable int
	}{
		{"low", 14},       // All exploitable at low
		{"medium", 14},    // All exploitable at medium
		{"high", 10},      // Some not exploitable at high
		{"impossible", 0}, // None exploitable at impossible
	}

	for _, tt := range tests {
		t.Run(tt.level, func(t *testing.T) {
			cells, err := ExploitableCells(tt.level)
			if err != nil {
				t.Fatalf("ExploitableCells(%s) = %v", tt.level, err)
			}

			if len(cells) < tt.minExploitable {
				t.Errorf("ExploitableCells(%s) = %d, want >= %d", tt.level, len(cells), tt.minExploitable)
			}
		})
	}
}

func TestImpossibleCells(t *testing.T) {
	cells, err := ImpossibleCells()
	if err != nil {
		t.Fatalf("ImpossibleCells() = %v", err)
	}

	if len(cells) != 14 {
		t.Errorf("ImpossibleCells() = %d, want 14", len(cells))
	}

	// All impossible cells should be non-exploitable
	for _, c := range cells {
		if c.Exploitable {
			t.Errorf("Impossible cell %s/%s is exploitable, want false", c.Level, c.Module)
		}
	}
}

func TestTotalCells(t *testing.T) {
	total, err := TotalCells()
	if err != nil {
		t.Fatalf("TotalCells() = %v", err)
	}

	if total != 56 {
		t.Errorf("TotalCells() = %d, want 56", total)
	}
}

func TestExploitableCount(t *testing.T) {
	// Low level: all 14 exploitable
	count, err := ExploitableCount("low")
	if err != nil {
		t.Fatalf("ExploitableCount(low) = %v", err)
	}
	if count != 14 {
		t.Errorf("ExploitableCount(low) = %d, want 14", count)
	}

	// Impossible level: none exploitable
	count, err = ExploitableCount("impossible")
	if err != nil {
		t.Fatalf("ExploitableCount(impossible) = %v", err)
	}
	if count != 0 {
		t.Errorf("ExploitableCount(impossible) = %d, want 0", count)
	}
}

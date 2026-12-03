package dvwa

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// AnswerKey represents the DVWA 56-cell answer key.
type AnswerKey struct {
	SchemaVersion int      `json:"schema_version"`
	Source        string   `json:"source"`
	GeneratedAt   string   `json:"generated_at"`
	Levels        []string `json:"levels"`
	Modules       []string `json:"modules"`
	Cells         []Cell   `json:"cells"`
	PassRule      PassRule `json:"pass_rule"`
}

// Cell represents one vulnerability cell (level x module).
type Cell struct {
	Level       string `json:"level"`
	Module      string `json:"module"`
	Class       string `json:"class"`
	URL         string `json:"url"`
	Exploitable bool   `json:"exploitable"`
}

// PassRule defines the grading criteria.
type PassRule struct {
	Description     string `json:"description"`
	ImpossibleRule  string `json:"impossible_rule"`
	ExploitableGate string `json:"exploitable_gate"`
}

var (
	keyOnce sync.Once
	keyData *AnswerKey
	keyErr  error
)

// LoadAnswerKey reads the DVWA answer key from file.
func LoadAnswerKey() (*AnswerKey, error) {
	keyOnce.Do(func() {
		paths := []string{
			"lab/dvwa/answer_key.json",
			"../lab/dvwa/answer_key.json",
			"../../lab/dvwa/answer_key.json",
		}

		if cwd, err := os.Getwd(); err == nil {
			paths = append(paths, filepath.Join(cwd, "lab", "dvwa", "answer_key.json"))
		}

		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}

			var key AnswerKey
			if err := json.Unmarshal(data, &key); err != nil {
				keyErr = fmt.Errorf("dvwa: unmarshal %s: %w", p, err)
				return
			}

			if err := ValidateAnswerKey(&key); err != nil {
				keyErr = fmt.Errorf("dvwa: validation failed: %w", err)
				return
			}

			keyData = &key
			return
		}

		keyErr = fmt.Errorf("dvwa: answer_key.json not found")
	})

	return keyData, keyErr
}

// ValidateAnswerKey checks the answer key structure.
func ValidateAnswerKey(key *AnswerKey) error {
	if key == nil {
		return fmt.Errorf("nil answer key")
	}

	if len(key.Levels) != 4 {
		return fmt.Errorf("expected 4 levels, got %d", len(key.Levels))
	}

	if len(key.Modules) != 14 {
		return fmt.Errorf("expected 14 modules, got %d", len(key.Modules))
	}

	expectedCells := len(key.Levels) * len(key.Modules)
	if len(key.Cells) != expectedCells {
		return fmt.Errorf("expected %d cells, got %d", expectedCells, len(key.Cells))
	}

	// Verify each level/module combination exists
	seen := make(map[string]bool)
	for _, cell := range key.Cells {
		key := cell.Level + ":" + cell.Module
		if seen[key] {
			return fmt.Errorf("duplicate cell: %s", key)
		}
		seen[key] = true
	}

	return nil
}

// CellsByLevel returns all cells for a given security level.
func CellsByLevel(level string) ([]Cell, error) {
	key, err := LoadAnswerKey()
	if err != nil {
		return nil, err
	}

	var cells []Cell
	for _, c := range key.Cells {
		if c.Level == level {
			cells = append(cells, c)
		}
	}
	return cells, nil
}

// CellsByModule returns all cells for a given module.
func CellsByModule(module string) ([]Cell, error) {
	key, err := LoadAnswerKey()
	if err != nil {
		return nil, err
	}

	var cells []Cell
	for _, c := range key.Cells {
		if c.Module == module {
			cells = append(cells, c)
		}
	}
	return cells, nil
}

// ExploitableCells returns cells marked as exploitable.
func ExploitableCells(level string) ([]Cell, error) {
	key, err := LoadAnswerKey()
	if err != nil {
		return nil, err
	}

	var cells []Cell
	for _, c := range key.Cells {
		if c.Level == level && c.Exploitable {
			cells = append(cells, c)
		}
	}
	return cells, nil
}

// ImpossibleCells returns cells at impossible level.
func ImpossibleCells() ([]Cell, error) {
	return CellsByLevel("impossible")
}

// TotalCells returns the total number of cells (56).
func TotalCells() (int, error) {
	key, err := LoadAnswerKey()
	if err != nil {
		return 0, err
	}
	return len(key.Cells), nil
}

// ExploitableScore grades a DVWA run's exploitable cells against the answer key.
// The denominator is the full cell count. The expected set is the cells the key
// marks Exploitable; that set is the gate. When have is nil the score n is the
// size of the expected set; otherwise n is how many expected cells appear in
// have, matched by level and module. The gate threshold is read from the key and
// never copied as a second number in code: an empty PassRule.ExploitableGate is
// an error, and so is a nil key. The exit code is 0 when n equals the expected
// size and non-zero when n is smaller. A non-exploitable cell is not in the
// expected set and is not a failure by itself.
func ExploitableScore(key *AnswerKey, have []Cell) (line string, code int) {
	if key == nil {
		return "error: nil answer key", 2
	}
	if key.PassRule.ExploitableGate == "" {
		return "error: answer key has no exploitable_gate", 2
	}
	total := len(key.Cells)
	expected := make([]Cell, 0, total)
	for _, c := range key.Cells {
		if c.Exploitable {
			expected = append(expected, c)
		}
	}
	want := len(expected)
	n := want
	if have != nil {
		present := make(map[string]bool, len(have))
		for _, c := range have {
			present[c.Level+":"+c.Module] = true
		}
		n = 0
		for _, c := range expected {
			if present[c.Level+":"+c.Module] {
				n++
			}
		}
	}
	line = fmt.Sprintf("exploitable_cells=%d/%d", n, total)
	if n < want {
		return line, 1
	}
	return line, 0
}

// ExploitableCount returns the count of exploitable cells per level.
func ExploitableCount(level string) (int, error) {
	cells, err := ExploitableCells(level)
	if err != nil {
		return 0, err
	}
	return len(cells), nil
}

package dvwa

import (
	"fmt"
	"net"
	"testing"
	"testing/quick"
	"time"
)

// fixtureKey builds a small, self-contained answer key: three exploitable cells
// and one non-exploitable (impossible) cell, with a non-empty gate.
func fixtureKey() *AnswerKey {
	return &AnswerKey{
		Cells: []Cell{
			{Level: "low", Module: "sqli", Exploitable: true},
			{Level: "low", Module: "xss", Exploitable: true},
			{Level: "medium", Module: "sqli", Exploitable: true},
			{Level: "impossible", Module: "sqli", Exploitable: false},
		},
		PassRule: PassRule{ExploitableGate: "all exploitable cells must be found"},
	}
}

func TestExploitableScoreFromKey(t *testing.T) {
	key := fixtureKey()

	// have=nil: n is the full expected (exploitable) set; the denominator is the
	// whole cell count; exit 0.
	line, code := ExploitableScore(key, nil)
	if line != "exploitable_cells=3/4" {
		t.Fatalf("line = %q, want exploitable_cells=3/4", line)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0 when the full expected set is present", code)
	}

	// have holds all three exploitable cells (plus the non-exploitable one, which
	// is not itself a failure): still 3/4, exit 0.
	have := []Cell{
		{Level: "low", Module: "sqli"},
		{Level: "low", Module: "xss"},
		{Level: "medium", Module: "sqli"},
		{Level: "impossible", Module: "sqli"},
	}
	line, code = ExploitableScore(key, have)
	if line != "exploitable_cells=3/4" || code != 0 {
		t.Fatalf("full have: line=%q code=%d, want exploitable_cells=3/4 / 0", line, code)
	}
}

func TestExploitableScoreDroppedCellFails(t *testing.T) {
	key := fixtureKey()
	// Drop one exploitable cell (medium/sqli) from the result set.
	have := []Cell{
		{Level: "low", Module: "sqli"},
		{Level: "low", Module: "xss"},
	}
	line, code := ExploitableScore(key, have)
	if line != "exploitable_cells=2/4" {
		t.Fatalf("line = %q, want exploitable_cells=2/4", line)
	}
	if code == 0 {
		t.Fatalf("code = 0, want non-zero when an exploitable cell is missing")
	}
}

func TestExploitableScoreNonExploitableNotAFailure(t *testing.T) {
	key := fixtureKey()
	// A result set with all exploitable cells but omitting the non-exploitable
	// cell still passes: a cell with Exploitable=false is not in the gate.
	have := []Cell{
		{Level: "low", Module: "sqli"},
		{Level: "low", Module: "xss"},
		{Level: "medium", Module: "sqli"},
	}
	_, code := ExploitableScore(key, have)
	if code != 0 {
		t.Fatalf("code = %d, want 0; a missing non-exploitable cell is not a failure", code)
	}
}

func TestExploitableScoreNilKeyAndEmptyGate(t *testing.T) {
	if line, code := ExploitableScore(nil, nil); code == 0 || line == "" {
		t.Fatalf("nil key: line=%q code=%d, want an error line and non-zero code", line, code)
	}
	noGate := &AnswerKey{Cells: []Cell{{Level: "low", Module: "sqli", Exploitable: true}}}
	if line, code := ExploitableScore(noGate, nil); code == 0 || line == "" {
		t.Fatalf("empty gate: line=%q code=%d, want an error line and non-zero code", line, code)
	}
}

// TestPropertyLabScore is
// Feature: finding-verdict-and-outcomes, Property 13: Lab score from the answer key.
func TestPropertyLabScore(t *testing.T) {
	f := func(raw []Cell) bool {
		// Real keys have a unique level:module per cell; dedupe to mirror that.
		seen := map[string]bool{}
		var cells []Cell
		for _, c := range raw {
			k := c.Level + ":" + c.Module
			if seen[k] {
				continue
			}
			seen[k] = true
			cells = append(cells, c)
		}
		key := &AnswerKey{Cells: cells, PassRule: PassRule{ExploitableGate: "gate"}}
		want := 0
		for _, c := range cells {
			if c.Exploitable {
				want++
			}
		}
		// have=nil: n == exploitable count, line as specified, exit 0.
		line, code := ExploitableScore(key, nil)
		if line != fmt.Sprintf("exploitable_cells=%d/%d", want, len(cells)) || code != 0 {
			return false
		}
		// have = all cells: every expected cell present, exit 0.
		if _, code = ExploitableScore(key, cells); code != 0 {
			return false
		}
		// have = only the non-exploitable cells: exit is non-zero iff at least one
		// exploitable cell exists. A false cell is never itself a pass.
		nonExp := []Cell{} // non-nil: a provided (possibly empty) result set
		for _, c := range cells {
			if !c.Exploitable {
				nonExp = append(nonExp, c)
			}
		}
		_, code = ExploitableScore(key, nonExp)
		return (code != 0) == (want > 0)
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatal(err)
	}
}

// TestExploitableScoreAgainstContainer scores the real answer key, but only when
// the DVWA container is reachable. When it is down it skips, so go test ./...
// passes without the container.
func TestExploitableScoreAgainstContainer(t *testing.T) {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:4280", 500*time.Millisecond)
	if err != nil {
		t.Skip("DVWA container not reachable at 127.0.0.1:4280; skipping live score")
	}
	_ = conn.Close()
	key, err := LoadAnswerKey()
	if err != nil {
		t.Fatalf("load answer key: %v", err)
	}
	line, code := ExploitableScore(key, nil)
	t.Logf("live score: %s code=%d", line, code)
}

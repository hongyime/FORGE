package workstate

import (
	"strings"
	"testing"
)

func TestParsePlanCountsAndNext(t *testing.T) {
	input := `# Plan

- [x] 1. first task
  Acceptance: done
- [ ] 2. second task
  Acceptance:
  - [ ] nested checkbox must be ignored
  - [x] nested done must be ignored
- [~] F3. gap task
- [ ] F4. final gap-less task
`
	p, err := ParsePlan(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if p.Done != 1 || p.Open != 2 || p.Gap != 1 {
		t.Fatalf("counts = done:%d open:%d gap:%d, want 1/2/1", p.Done, p.Open, p.Gap)
	}
	if p.Next == nil {
		t.Fatal("next task is nil")
	}
	if p.Next.ID != "2" || p.Next.Text != "second task" || p.Next.Line != 5 {
		t.Fatalf("next = %+v, want ID 2 line 5", p.Next)
	}
}

func TestParsePlanIgnoresFencedCheckboxes(t *testing.T) {
	input := "- [x] 1. real\n```\n- [ ] 99. example inside fence\n```\n"
	p, err := ParsePlan(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if p.Done != 1 || p.Open != 0 || p.Gap != 0 {
		t.Fatalf("counts = %d/%d/%d, want 1/0/0", p.Done, p.Open, p.Gap)
	}
	if p.Next != nil {
		t.Fatalf("next = %+v, want nil", p.Next)
	}
}

func TestParsePlanAllChecked(t *testing.T) {
	p, err := ParsePlan(strings.NewReader("- [x] 1. done\n- [~] F1. gap\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Next != nil {
		t.Fatalf("next = %+v, want nil", p.Next)
	}
	if p.Open != 0 || p.Done != 1 || p.Gap != 1 {
		t.Fatalf("counts = %d/%d/%d", p.Done, p.Open, p.Gap)
	}
}

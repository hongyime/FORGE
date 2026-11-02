// Package workstate reads and writes FORGE's local work-recovery state:
// plan checkboxes, the boulder pointer, worker heartbeats and the work ledger.
// It is dev tooling only and never touches product code or the database.
package workstate

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Task is one column-zero plan checkbox that names a numbered task.
type Task struct {
	ID   string
	Text string
	Line int
}

// Plan is the parsed state of a plan markdown file.
type Plan struct {
	Path string
	Name string
	Done int
	Open int
	Gap  int
	Next *Task
}

var (
	// Column-zero only: nested (indented) checkboxes under acceptance or
	// evidence sections are intentionally ignored.
	checkboxLine = regexp.MustCompile(`^- \[([ x~])\] (.*)$`)
	taskLine     = regexp.MustCompile(`^(F?\d+)\.\s*(.*)$`)
)

// ParsePlanFile parses a plan markdown file from disk.
func ParsePlanFile(path string) (*Plan, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read plan %s: %w", path, err)
	}
	defer f.Close()

	p, err := ParsePlan(f)
	if err != nil {
		return nil, fmt.Errorf("parse plan %s: %w", path, err)
	}
	p.Path = path
	p.Name = strings.TrimSuffix(filepath.Base(path), ".md")
	return p, nil
}

// ParsePlan parses plan markdown and returns checkbox counts plus the first
// unchecked numbered task. Fenced code blocks are skipped so examples do not
// count as tasks.
func ParsePlan(r io.Reader) (*Plan, error) {
	p := &Plan{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	inFence := false
	for line := 1; sc.Scan(); line++ {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(raw, "- [") {
			continue
		}
		m := checkboxLine.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		switch m[1] {
		case "x":
			p.Done++
		case " ":
			p.Open++
		case "~":
			p.Gap++
		}
		if m[1] != " " || p.Next != nil {
			continue
		}
		if t := taskLine.FindStringSubmatch(m[2]); t != nil {
			p.Next = &Task{ID: t[1], Text: strings.TrimSpace(t[2]), Line: line}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return p, nil
}

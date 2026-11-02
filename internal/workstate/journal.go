package workstate

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Event is one append-only ledger line.
type Event struct {
	Task  string    `json:"task"`
	Event string    `json:"event"`
	Note  string    `json:"note,omitempty"`
	TS    time.Time `json:"ts"`
}

// AppendEvent appends one JSON line to path with O_APPEND and fsyncs it.
func AppendEvent(path string, ev Event) error {
	if ev.Task == "" || ev.Event == "" {
		return fmt.Errorf("journal event requires task and event")
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now()
	}
	ev.TS = ev.TS.UTC()

	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Replay returns the last event per task and the set of tasks whose last event
// is a completion. Malformed or task-less lines (the legacy ledger has a few
// truncated ones) are skipped and counted.
func Replay(r io.Reader) (last map[string]Event, completed map[string]bool, skipped int, err error) {
	last = make(map[string]Event)
	completed = make(map[string]bool)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Task == "" {
			skipped++
			continue
		}
		last[ev.Task] = ev
		if isCompletion(ev.Event) {
			completed[ev.Task] = true
		} else {
			delete(completed, ev.Task)
		}
	}
	return last, completed, skipped, sc.Err()
}

// ReplayFile replays a ledger file.
func ReplayFile(path string) (last map[string]Event, completed map[string]bool, skipped int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read journal %s: %w", path, err)
	}
	defer f.Close()
	return Replay(f)
}

func isCompletion(event string) bool {
	switch strings.ToLower(event) {
	case "task-completed", "completed", "complete", "done", "finished":
		return true
	}
	return false
}

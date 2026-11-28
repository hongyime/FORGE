package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	pgdb "forge/db"
)

const eventMirrorFileName = "events.jsonl"

// EventMirrorSnapshot is a deterministic, zero-AI health view of the projector.
type EventMirrorSnapshot struct {
	BatchesFlushed     int64
	EventsMirrored     int64
	BatchDrains        int64
	AgeDrains          int64
	TerminalDrains     int64
	LastFlushLatencyMS int64
	MaxFlushLatencyMS  int64
	Errors             int64
}

type eventMirrorReason int

const (
	eventMirrorBatch eventMirrorReason = iota
	eventMirrorAge
	eventMirrorTerminal
)

// eventMirror projects the durable outbox to a task-owned archive file. It
// rewrites the complete ordered stream atomically, so replay after a crash can
// never append duplicate JSONL lines before the PostgreSQL checkpoint advances.
type eventMirror struct {
	pg        *pgdb.DB
	dir       string
	batch     int
	maxAge    time.Duration
	stop      chan struct{}
	done      chan struct{}
	flushMu   sync.Mutex
	counterMu sync.RWMutex
	counters  EventMirrorSnapshot
}

func newEventMirror(pg *pgdb.DB, dir string, batch int, maxAge time.Duration) *eventMirror {
	if batch < 1 {
		batch = 1
	}
	if maxAge <= 0 {
		maxAge = time.Second
	}
	return &eventMirror{pg: pg, dir: dir, batch: batch, maxAge: maxAge, stop: make(chan struct{}), done: make(chan struct{})}
}

func eventMirrorPath(dir, taskID string) string {
	return filepath.Join(dir, "tasks", taskID, eventMirrorFileName)
}

func (m *eventMirror) Start() {
	if m == nil || m.pg == nil {
		return
	}
	go func() {
		defer close(m.done)
		interval := m.maxAge
		if interval > 250*time.Millisecond {
			interval = 250 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			_ = m.Poll()
			select {
			case <-m.stop:
				return
			case <-ticker.C:
			}
		}
	}()
}

func (m *eventMirror) Stop() {
	if m == nil {
		return
	}
	select {
	case <-m.done:
		return
	default:
	}
	close(m.stop)
	<-m.done
}

// Poll flushes only streams that meet the configured event-count or age trigger.
func (m *eventMirror) Poll() error {
	if m == nil || m.pg == nil {
		return nil
	}
	pending, err := m.pg.PendingTaskEventMirrors()
	if err != nil {
		m.recordError()
		return err
	}
	now := time.Now()
	for _, item := range pending {
		reason := eventMirrorAge
		if item.Count >= m.batch {
			reason = eventMirrorBatch
		} else if now.Sub(item.OldestAt) < m.maxAge {
			continue
		}
		if err := m.flush(item.TaskID, reason); err != nil {
			return err
		}
	}
	return nil
}

// Drain is the terminal-transition hook. It is normally invoked in a goroutine.
func (m *eventMirror) Drain(taskID int64) error { return m.flush(taskID, eventMirrorTerminal) }

func (m *eventMirror) flush(taskID int64, reason eventMirrorReason) error {
	if m == nil || m.pg == nil || taskID <= 0 {
		return nil
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	started := time.Now()
	events, err := m.pg.ListTaskEventOutbox(taskID, 0)
	if err != nil {
		m.recordError()
		return err
	}
	if len(events) == 0 {
		return nil
	}
	var content bytes.Buffer
	for _, event := range events {
		line, err := json.Marshal(struct {
			Sequence int64           `json:"sequence"`
			Type     string          `json:"type"`
			At       time.Time       `json:"at"`
			Payload  json.RawMessage `json:"payload"`
		}{event.ID, event.Kind, event.CreatedAt.UTC(), event.Payload})
		if err != nil {
			m.recordError()
			return err
		}
		content.Write(line)
		content.WriteByte('\n')
	}
	path := eventMirrorPath(m.dir, strconv.FormatInt(taskID, 10))
	if err := writeEventMirror(path, content.Bytes()); err != nil {
		m.recordError()
		return err
	}
	if err := m.pg.AdvanceTaskEventMirrorCheckpoint(taskID, events[len(events)-1].ID); err != nil {
		m.recordError()
		return err
	}
	m.counterMu.Lock()
	m.counters.BatchesFlushed++
	m.counters.EventsMirrored += int64(len(events))
	switch reason {
	case eventMirrorBatch:
		m.counters.BatchDrains++
	case eventMirrorAge:
		m.counters.AgeDrains++
	case eventMirrorTerminal:
		m.counters.TerminalDrains++
	}
	latency := time.Since(started).Milliseconds()
	m.counters.LastFlushLatencyMS = latency
	if latency > m.counters.MaxFlushLatencyMS {
		m.counters.MaxFlushLatencyMS = latency
	}
	m.counterMu.Unlock()
	return nil
}

func writeEventMirror(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary := path + ".tmp"
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(content); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Chmod(temporary, 0o600); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("replace event mirror: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	closeErr := dir.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (m *eventMirror) recordError() { m.counterMu.Lock(); m.counters.Errors++; m.counterMu.Unlock() }

// Snapshot returns a stable copy without contacting PostgreSQL or any model.
func (m *eventMirror) Snapshot() EventMirrorSnapshot {
	if m == nil {
		return EventMirrorSnapshot{}
	}
	m.counterMu.RLock()
	defer m.counterMu.RUnlock()
	return m.counters
}

package autopilot

import "sync"

// MemoryLog is an in-memory EventLog for tests and local dry runs.
type MemoryLog struct {
	mu     sync.Mutex
	events []Event
}

// NewMemoryLog returns an empty in-memory event log.
func NewMemoryLog() *MemoryLog { return &MemoryLog{} }

// Append stores one event in arrival order.
func (m *MemoryLog) Append(ev Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}

// List returns taskID's events in arrival order. A positive limit keeps the most
// recent events; zero keeps all.
func (m *MemoryLog) List(taskID int64, limit int) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []Event
	for _, ev := range m.events {
		if ev.TaskID == taskID {
			out = append(out, ev)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

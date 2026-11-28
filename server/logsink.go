package server

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"forge/db"
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / ...), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logStore is the DB surface the sink needs; *db.DB implements it.
type logStore interface {
	InsertLog(level, tag, text string) (int64, error)
	RecentLogs(limit int) ([]*db.DBLog, error)
	ListLogsAfter(afterID int64, limit int) ([]*db.DBLog, error)
	OldestLogID() (int64, error)
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu       sync.Mutex
	ring     []LogLine
	cap      int
	seq      int64
	idx      map[int64]int64 // seq -> slot; slot-Next minus len(ring) is the ring offset
	slotNext int64
	subs     map[chan LogLine]struct{}
	out      io.Writer // passthrough (stderr)

	dbOnce      sync.Once
	dbCh        chan dbWriteReq // buffered async channel; nil until SetDB is called
	store       logStore
	dbPersisted atomic.Int64
	dbLost      atomic.Int64
	dbRetries   atomic.Int64
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async goroutine that persists every subsequent log line to DB.
func (s *logSinkT) SetDB(ctx context.Context, pg logStore) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.store = pg
		s.mu.Unlock()

		// Restore last 100 rows from DB -> prepend to ring as history context.
		if logs, err := pg.RecentLogs(100); err == nil && len(logs) > 0 {
			s.mu.Lock()
			restored := make([]LogLine, 0, len(logs))
			for _, l := range logs {
				s.seq++
				restored = append(restored, LogLine{
					Seq:   s.seq,
					DBID:  l.ID,
					TS:    l.CreatedAt.Format(time.RFC3339),
					Level: l.Level,
					Tag:   l.Tag,
					Text:  l.Text,
				})
			}
			// Prepend history before any in-memory startup logs already in ring.
			s.ring = append(restored, s.ring...)
			if len(s.ring) > s.cap {
				s.ring = s.ring[len(s.ring)-s.cap:]
			}
			s.reindex()
			s.mu.Unlock()
		}

		// Async writer: picks from channel and inserts into server_logs.
		// Uses os.Stderr directly to report errors and avoids recursive log calls.
		go func() {
			for {
				select {
				case req, ok := <-ch:
					if !ok {
						return
					}
					var id int64
					var err error
					for attempt := 0; attempt < 3; attempt++ {
						id, err = pg.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
						if err == nil {
							break
						}
						if attempt < 2 {
							s.dbRetries.Add(1)
							time.Sleep(10 * time.Millisecond)
						}
					}
					if err != nil {
						s.dbLost.Add(1)
						_, _ = os.Stderr.Write([]byte("[logsink] db write: " + err.Error() + "\n"))
						continue
					}
					s.dbPersisted.Add(1)
					// Stamp DBID back into the ring entry so history pagination works.
					persisted := req.ll
					persisted.Seq = id
					persisted.DBID = id
					s.mu.Lock()
					if n := len(s.ring); n > 0 && s.ring[n-1].Seq == req.seq {
						s.ring[n-1].DBID = id // fast path: newest line, no map lookup
					} else if i, ok := s.lookup(req.seq); ok {
						s.ring[i].DBID = id
					}
					subs := make([]chan LogLine, 0, len(s.subs))
					for sub := range s.subs {
						subs = append(subs, sub)
					}
					s.mu.Unlock()
					for _, sub := range subs {
						select {
						case sub <- persisted:
						default:
						}
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	})
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	_, _ = s.out.Write(p) // keep the terminal output
	line := strings.TrimRight(string(p), "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	if s.idx == nil {
		s.reindex()
	}
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	s.idx[l.Seq] = s.slotNext
	s.slotNext++
	if len(s.ring) > s.cap {
		drop := len(s.ring) - s.cap
		for _, evicted := range s.ring[:drop] {
			delete(s.idx, evicted.Seq)
		}
		s.ring = s.ring[drop:]
	}
	ch := s.dbCh
	s.mu.Unlock()

	// Async DB write (non-blocking; drops if channel is full under extreme load).
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
			s.dbLost.Add(1)
		}
	}

}

func (s *logSinkT) persistenceStats() map[string]int64 {
	return map[string]int64{"persisted": s.dbPersisted.Load(), "lost": s.dbLost.Load(), "retries": s.dbRetries.Load()}
}

// reindex rebuilds the seq->slot map from the current ring; caller holds s.mu.
func (s *logSinkT) reindex() {
	s.idx = make(map[int64]int64, len(s.ring))
	for i := range s.ring {
		s.idx[s.ring[i].Seq] = int64(i)
	}
	s.slotNext = int64(len(s.ring))
}

// lookup resolves a seq to its ring index; caller holds s.mu.
func (s *logSinkT) lookup(seq int64) (int, bool) {
	slot, ok := s.idx[seq]
	if !ok {
		return 0, false
	}
	i := int(slot - (s.slotNext - int64(len(s.ring))))
	if i < 0 || i >= len(s.ring) || s.ring[i].Seq != seq {
		return 0, false
	}
	return i, true
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

// persistedAfter reads durable log rows for resumable SSE replay.
func (s *logSinkT) persistedAfter(afterID int64, limit int) (lines []LogLine, oldestID int64, err error) {
	s.mu.Lock()
	store := s.store
	s.mu.Unlock()
	if store == nil {
		return nil, 0, nil
	}
	oldestID, err = store.OldestLogID()
	if err != nil {
		return nil, 0, err
	}
	rows, err := store.ListLogsAfter(afterID, limit)
	if err != nil {
		return nil, 0, err
	}
	lines = make([]LogLine, 0, len(rows))
	for _, row := range rows {
		lines = append(lines, LogLine{Seq: row.ID, DBID: row.ID, TS: row.CreatedAt.Format(time.RFC3339), Level: row.Level, Tag: row.Tag, Text: row.Text})
	}
	return lines, oldestID, nil
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	for _, k := range []string{"fatal", "panic", "error", "err:", "\u5931\u8d25", "\u4e22\u5f03", "\u62d2\u7edd", "[x]", "\u4e0d\u53ef\u8fbe"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "\u7981\u7528", "skip", "stopped", "warning", "\u91cd\u8bd5"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}

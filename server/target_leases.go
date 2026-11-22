package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"forge/db"
)

const (
	// targetFailureWindow bounds the terminal-failure counter. A root that keeps
	// failing inside the window becomes skippable after targetFailureLimit.
	targetFailureWindow = 24 * time.Hour
	targetFailureLimit  = 3
	// targetFailureKeySuffix is the scheduler_state key tail for a target counter.
	targetFailureKeySuffix = "failures"
)

// targetFailureNow is the clock seam tests use to advance the window.
var targetFailureNow = time.Now

// targetFailureRecord is the persisted counter payload. WindowStart is unix
// seconds; a record older than targetFailureWindow starts over.
type targetFailureRecord struct {
	Count       int   `json:"count"`
	WindowStart int64 `json:"window_start"`
}

// targetLeaseRef is one task-owned target/kind pair.
type targetLeaseRef struct {
	Target string
	Kind   string
}

// releaseTerminalTargets releases the leases a terminating task owns and records
// the terminal-failure counter for failed/timeout ends. It is a safe no-op when
// the task never claimed a lease, and errors are logged rather than allowed to
// change the task's terminal status.
func (m *Manager) releaseTerminalTargets(taskID string, status string) {
	if m == nil || m.pg == nil {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return
	}
	task, err := m.pg.GetTask(id)
	if err != nil || task == nil {
		return
	}
	failed := status == "failed" || status == "timeout"
	hasFindings := false
	if !failed {
		findings, _, err := m.pg.ListFindingsPage(db.FindingFilter{TaskID: taskID}, 1, 1)
		if err == nil && len(findings) > 0 {
			hasFindings = true
		}
	}
	for _, ref := range m.taskTargetRefs(task) {
		// Release the campaign admission reservation for this target (no-op for
		// tasks that were never campaign-admitted).
		m.campaignReleaseTarget(ref.Target)
		if !failed && !hasFindings {
			requeued, err := m.pg.RequeueTargetLeaseWithCompoundedBackoff(ref.Target, ref.Kind, id)
			if err != nil {
				log.Printf("[lease] task %d requeue %s %s: %v", id, ref.Kind, ref.Target, err)
			} else if !requeued {
				log.Printf("[lease] task %d target %s %s exhausted after max retries", id, ref.Kind, ref.Target)
			} else {
				log.Printf("[lease] task %d target %s %s requeued with compounded backoff", id, ref.Kind, ref.Target)
			}
			continue
		}
		errMsg := ""
		if failed {
			errMsg = status
		}
		if err := m.pg.ReleaseTargetLease(ref.Target, ref.Kind, id, errMsg); err != nil {
			log.Printf("[lease] task %d release %s %s: %v", id, ref.Kind, ref.Target, err)
			continue
		}
		if failed {
			if err := m.recordTargetFailure(ref.Kind, ref.Target); err != nil {
				log.Printf("[lease] task %d failure counter %s %s: %v", id, ref.Kind, ref.Target, err)
			}
		}
	}
}

// HeartbeatTaskLeases updates the heartbeat timestamp on every claimed target lease
// owned by the given task.
func (m *Manager) HeartbeatTaskLeases(taskID int64) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return
	}
	if _, err := m.pg.Exec(`UPDATE target_leases SET updated_at = now() WHERE task_id = $1 AND state = 'claimed'`, taskID); err != nil {
		log.Printf("[lease] task %d heartbeat by task_id: %v", taskID, err)
	}
	task, err := m.pg.GetTask(taskID)
	if err != nil || task == nil {
		return
	}
	for _, ref := range m.taskTargetRefs(task) {
		if _, err := m.pg.HeartbeatTargetLease(ref.Target, ref.Kind); err != nil {
			log.Printf("[lease] task %d heartbeat %s %s: %v", taskID, ref.Kind, ref.Target, err)
		}
	}
}

// taskTargetRefs collects the leases a task owns: its intake goal and every
// target the discovery pipeline auto-added for it.
func (m *Manager) taskTargetRefs(task *db.Task) []targetLeaseRef {
	if task == nil {
		return nil
	}
	refs := map[string]targetLeaseRef{}
	add := func(target, kind string) {
		target = strings.TrimSpace(target)
		kind = strings.TrimSpace(kind)
		if target == "" || kind == "" {
			return
		}
		refs[kind+"\x00"+strings.ToLower(target)] = targetLeaseRef{Target: target, Kind: kind}
	}
	if target, kind, err := normalizeIntakeTarget(task.Goal); err == nil {
		add(target, kind)
	}
	if task.ID > 0 && m.pg != nil {
		rows, err := m.pg.Query(`SELECT target, kind FROM target_leases WHERE task_id = $1`, task.ID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var t, k string
				if err := rows.Scan(&t, &k); err == nil {
					add(t, k)
				}
			}
		}
	}
	if task.ExplorationID > 0 {
		acts, _, err := m.pg.Exploration(task.ExplorationID).ActivityList(nil, 0, 1000)
		if err == nil {
			for _, act := range acts {
				if act.Kind != "target_auto_add" || len(act.Metadata) == 0 {
					continue
				}
				var meta struct {
					Target     string `json:"target"`
					Provenance string `json:"provenance"`
				}
				if json.Unmarshal(act.Metadata, &meta) == nil {
					add(meta.Target, meta.Provenance)
				}
			}
		}
	}
	out := make([]targetLeaseRef, 0, len(refs))
	for _, ref := range refs {
		out = append(out, ref)
	}
	return out
}

// recordTargetFailure increments the per-target terminal-failure counter in
// scheduler_state. The key carries only a hash of the target, never the raw value.
func (m *Manager) recordTargetFailure(kind, target string) error {
	if m == nil || m.pg == nil {
		return nil
	}
	key := targetFailureKey(kind, target)
	now := targetFailureNow()
	rec := m.loadTargetFailure(key, now)
	if rec.WindowStart == 0 {
		rec.WindowStart = now.Unix()
	}
	rec.Count++
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return m.pg.SetSchedState(key, string(raw))
}

// targetFailureCount reports the in-window failure count for one target.
func (m *Manager) targetFailureCount(kind, target string) int {
	if m == nil || m.pg == nil {
		return 0
	}
	return m.loadTargetFailure(targetFailureKey(kind, target), targetFailureNow()).Count
}

// shouldSkipRoot reports whether the root already failed targetFailureLimit times
// inside the 24h window. It is the only consumer-facing surface for the counter.
func (m *Manager) shouldSkipRoot(root string) bool {
	return m.targetFailureCount("root_domain", root) >= targetFailureLimit
}

func (m *Manager) loadTargetFailure(key string, now time.Time) targetFailureRecord {
	raw, err := m.pg.GetSchedState(key)
	if err != nil || strings.TrimSpace(raw) == "" {
		return targetFailureRecord{}
	}
	var rec targetFailureRecord
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return targetFailureRecord{}
	}
	if rec.WindowStart <= 0 || now.Sub(time.Unix(rec.WindowStart, 0)) >= targetFailureWindow {
		return targetFailureRecord{}
	}
	return rec
}

func targetFailureKey(kind, target string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(target))))
	return fmt.Sprintf("%s:%s:%s", strings.TrimSpace(kind), hex.EncodeToString(sum[:]), targetFailureKeySuffix)
}

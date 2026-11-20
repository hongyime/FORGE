package server

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"forge/notify"
)

const (
	operationalAlertRepeat = 15 * time.Minute
	operationalAlertTick   = time.Minute
	stalledTaskAfter       = 2 * time.Minute
)

type operationalAlertState struct {
	failed bool
	last   time.Time
}

type operationalAlertTracker struct {
	mu     sync.Mutex
	states map[string]operationalAlertState
}

// observeOperationalAlert emits failure and recovery events. Repeated failures
// are rate-limited per component/subject so an outage cannot flood channels.
func (s *Server) observeOperationalAlert(ctx context.Context, component, subject, detail string, failed bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	key := component + ":" + subject
	now := time.Now()
	s.operationalAlerts.mu.Lock()
	if s.operationalAlerts.states == nil {
		s.operationalAlerts.states = map[string]operationalAlertState{}
	}
	previous, seen := s.operationalAlerts.states[key]
	if !failed && (!seen || !previous.failed) {
		s.operationalAlerts.mu.Unlock()
		return
	}
	if seen && previous.failed == failed && (!failed || now.Sub(previous.last) < operationalAlertRepeat) {
		s.operationalAlerts.mu.Unlock()
		return
	}
	s.operationalAlerts.states[key] = operationalAlertState{failed: failed, last: now}
	s.operationalAlerts.mu.Unlock()

	state, severity := "recovered", "medium"
	if failed {
		state, severity = "failed", "high"
	}
	_, err := s.m.pg.AddNotificationEvent(ctx, notify.EventOperationalAlert, 0, notify.Snapshot{
		Kind:      notify.EventOperationalAlert,
		Name:      "FORGE operational alert: " + component,
		VulnClass: "operational",
		Severity:  severity,
		Summary:   fmt.Sprintf("%s %s: %s", subject, state, detail),
	})
	if err != nil {
		log.Printf("[operational-alert] record component=%s subject=%s failed=%t: %v", component, subject, failed, err)
	}
}

func (s *Server) operationalAlertLoop() {
	t := time.NewTicker(operationalAlertTick)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.checkStalledTasks()
		}
	}
}

func (s *Server) checkStalledTasks() {
	if s == nil || s.m == nil || s.engine == nil {
		return
	}
	now := time.Now().Unix()
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		last := s.engine.LastActivity(task.ID)
		stalled := s.engine.Started(task.ID) && !lifecycle.Paused && !lifecycle.Queued &&
			!s.engine.IsPaused(task.ID) && !isTerminalStatus(lifecycle.Status) &&
			s.engine.ActiveLLMCalls(task.ID) == 0 && last > 0 && now-last > int64(stalledTaskAfter.Seconds())
		s.observeOperationalAlert(s.ctx, "task", task.ID, "task activity is stalled", stalled)
	}
}

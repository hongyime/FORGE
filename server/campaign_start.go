package server

import (
	"context"
	"strconv"
	"time"
)

// campaignAdmissionSnapshot is the scheduler state captured at admission time,
// recorded in telemetry so the requested/effective caps are auditable.
type campaignAdmissionSnapshot struct {
	Active int
	Slots  int
	Limit  int
	Budget int
}

// campaignStartFn is the delayed-start seam; nil uses the production timer.
type campaignStartFn func(*Task, time.Duration)

// campaignStartDelay samples the start jitter, overridden by any provider
// Retry-After currently in force across the requested provider or any paused provider.
func (s *Server) campaignStartDelay(provider string) time.Duration {
	timing := s.campaignTimingState()
	var retryAfter time.Duration
	if s != nil && s.m != nil {
		retryAfter = s.m.providerPauseRemaining(provider, timing.Now())
		if maxPaused := s.m.maxCampaignProviderPauseRemaining(timing.Now()); maxPaused > retryAfter {
			retryAfter = maxPaused
		}
	}
	return timing.StartDelayWithRetryAfter(retryAfter)
}

// scheduleCampaignStart records the start telemetry once the task id exists and
// then starts the task asynchronously after the sampled jitter. The tick loop
// never sleeps. Burst admission is re-checked at fire time.
func (s *Server) scheduleCampaignStart(task *Task, rec campaignStartRecord, seedText string) {
	if s == nil || task == nil || s.m == nil {
		return
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	delay := s.campaignStartDelay("feed")
	rec.DelayMS = delay.Milliseconds()
	if rec.QueueTimeMS == 0 {
		rec.QueueTimeMS = delay.Milliseconds()
	}
	if err := s.m.recordCampaignStartTelemetry(taskID, rec); err != nil {
		// Telemetry must never block a start.
	}
	if s.campaignStartFn != nil {
		s.campaignStartFn(task, delay)
		return
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go s.runDelayedCampaignStart(ctx, task, delay, seedText)
}

func (s *Server) runDelayedCampaignStart(ctx context.Context, task *Task, delay time.Duration, seedText string) {
	if delay < 0 {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	for !s.campaignAdmitStart() {
		timer.Reset(campaignBurstPause())
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
	if !s.campaignEnabled() || task.lifecycleSnapshot().Paused || (s.engine != nil && s.engine.IsPaused(task.ID)) {
		return
	}
	if s.engine != nil && s.engine.IsDeleting(task.ID) {
		return
	}
	s.launchCampaignTask(task, seedText)
}

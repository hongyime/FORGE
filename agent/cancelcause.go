package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"The user paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). The current Planner/Worker run was cancelled; running intents are returned to the frontier (open) and re-claimed from scratch after the task resumes")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrator agent paused the task",
		"The orchestrator agent invoked the pause_task tool to pause this task. The current Planner/Worker run was cancelled; running intents are returned to the frontier (open) and re-executed after resume")
	AbortTaskDeleted = cause("task_deleted", "Task deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled the task's running Planner, Worker, and main agent. The results of this run will not be used")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored paused state",
		"The backend restored the task's persisted paused state on startup. This run was cancelled; normally no agent is running during recovery")
	AbortGoalMet = cause("goal_met", "Planner determined goal is met",
		"The planner determined the task goal was met and marked the task done, then cancelled still-running Workers; those intents are marked stopped rather than failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout drain grace exhausted",
		"After the task reached timeout the platform waited for running Workers to finish gracefully, but the 90-second drain grace was insufficient, so it hard-cancelled them; intents are marked exhausted and facts/assets written during wrap-up are kept")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"The planner invoked kill_work to terminate this intent, usually because the direction was off-track or no longer valuable; the intent is marked stopped and is not automatically re-claimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"The user paused a running Worker. This call was cancelled and the intent moved to paused; the intent, facts, findings, and activity already recorded are kept and execution restarts from scratch after resume")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"The user deleted a running Worker. This call was cancelled; after the Worker exits its write region the server applies the selected delete mode -- a soft delete only marks it deleted and keeps all output, while a hard delete cascades the intent and downstream nodes supported only by it")
	AbortWorkFinished = cause("work_finished", "Worker finished and released context",
		"The Worker finished normally and the engine released its context in detachWork. This is not an interruption; if it appears in an interruption message, the cancellation and finish events raced")
	AbortPausedRaceGuard = cause("paused_race_guard", "Refusing to start a run while paused",
		"While the task is paused the engine refuses to issue a new execution context, preventing a race between claim and pause from starting a Worker; claimed intents are returned to the frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"The user clicked stop, aborting the current main-agent or conversation-agent run. Activity already recorded is kept and another message can be sent")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task paused and aborted chat turn",
		"When the user paused the task, the running main-agent conversation was cancelled too. Activity already recorded is kept; the turn is not replayed automatically after the task resumes")
	AbortChatTurnFinished = cause("chat_turn_finished", "Conversation turn finished normally",
		"The conversation turn finished normally and the server is releasing its context. This is not an interruption; if it appears in an interruption message, the cancellation and finish events raced")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend received SIGINT or SIGTERM and is restarting, upgrading, or shutting down. All running agents are cancelled; running intents left after restart are reset to open and re-executed")
	AbortRunHardTimeout = cause("run_hard_timeout", "Per-run hard timeout backstop fired",
		"A single run exceeded the soft wall-clock budget plus grace, meaning a model request or tool did not return for a long time and normal turn-boundary wrap-up could not run. Check the last tool call that did not return")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached its deadline",
			"Upstream context reached its deadline, but the owner did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller did not attach a named cause",
			"Upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it at that cancellation point", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}

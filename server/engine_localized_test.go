package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"forge/db"
)

//

func TestControlWorkNoRunningWorkErrorLocalized(t *testing.T) {
	e := NewEngine(nil)
	err := e.ControlWork(context.Background(), 42, "pause")
	if err == nil {
		t.Fatal("\uC2E4\uD589 \uC911 work \uAC00 \uC5C6\uB294\uB370 ControlWork \uAC00 nil \uC744 \uBC18\uD658\uD588\uC2B5\uB2C8\uB2E4")
	}
	if !errors.Is(err, errWorkControlConflict) {
		t.Fatalf("errors.Is(err, errWorkControlConflict) = false, err=%v", err)
	}
	assertEnglishOutput(t, "control_work_no_running", err.Error())
}

func TestEngineUserFacingErrorsLocalized(t *testing.T) {
	for _, c := range []struct {
		label, msg string
	}{
		{"work_control_busy", fmt.Errorf(errWorkControlBusyFmt, errWorkControlConflict, int64(42), "pause").Error()},
		{"work_control_wait", fmt.Errorf(errWorkControlWaitFmt, int64(42), "pause", context.DeadlineExceeded).Error()},
		{"detached_worker_not_ready", errDetachedWorkerNotReady},
		{"detached_state_conflict", fmt.Errorf(errIntentCtrlStateConflictFmt, db.ErrIntentStateConflict).Error()},
	} {
		assertEnglishOutput(t, c.label, c.msg)
	}
}

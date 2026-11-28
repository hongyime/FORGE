package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/db"
)

func TestTaskControlErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"task_deleting":          errTaskCtrlDeleting,
		"task_terminal_pause":    errTaskCtrlTerminalPause,
		"task_already_paused":    errTaskCtrlAlreadyPaused,
		"batch_size":             errTaskCtrlBatchSizeFmt,
		"intent_inherited":       errIntentCtrlInheritedReadonly,
		"intent_only_running":    errIntentCtrlOnlyRunningPause,
		"intent_only_paused":     errIntentCtrlOnlyPausedResume,
		"intent_state_conflict":  errIntentCtrlStateConflictFmt,
		"intent_only_deletable":  errIntentCtrlOnlyDeletable,
		"intent_reason_required": errIntentCtrlReasonRequired,
	}
	for label, msg := range cases {
		assertEnglishOutput(t, label, msg)
	}
}

func TestTaskControlApplyResponsesLocalized(t *testing.T) {

	terminalServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "done"}
		return &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}, tk
	}

	pausedServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "running", Paused: true}
		return &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}, tk
	}

	deletingServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "running"}
		s := &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}
		s.engine.deleting.Store("1", true)
		return s, tk
	}

	cases := []struct {
		name  string
		setup func() (*Server, *Task)
		want  string
	}{
		{"terminal", terminalServer, errTaskCtrlTerminalPause},
		{"already-paused", pausedServer, errTaskCtrlAlreadyPaused},
		{"deleting", deletingServer, errTaskCtrlDeleting},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, tk := c.setup()
			_, err := s.applyTaskControl(tk, "pause")
			if err == nil {
				t.Fatalf("\uC624\uB958\uB97C \uAE30\uB300\uD588\uC73C\uB098 nil \uC774 \uBC18\uD658\uB418\uC5C8\uC2B5\uB2C8\uB2E4")
			}
			if err.Error() != c.want {
				t.Fatalf("\uBC18\uD658 \uC624\uB958 = %q, \uAE30\uB300 = %q", err.Error(), c.want)
			}
			assertEnglishOutput(t, c.name, err.Error())
		})
	}
}

func TestControlTasksBatchResponsesLocalized(t *testing.T) {
	t.Run("size-error", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/control",
			strings.NewReader(`{"task_ids":[],"action":"pause"}`))
		rec := httptest.NewRecorder()
		s.controlTasksBatch(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 = 400 (\uBCF8\uBB38 %q)", rec.Code, rec.Body.String())
		}
		got := decodeErrorField(t, rec.Body.Bytes())
		want := fmt.Sprintf(errTaskCtrlBatchSizeFmt, maxBatchControlIDs)
		if got != want {
			t.Fatalf("\uC751\uB2F5 \uBB38\uAD6C = %q, \uAE30\uB300 = %q", got, want)
		}
		if !strings.Contains(got, "100") {
			t.Fatalf("\uD06C\uAE30 \uC0C1\uD55C 100 \uC774 \uBB38\uAD6C\uC5D0 \uBC18\uC601\uB418\uC9C0 \uC54A\uC558\uC2B5\uB2C8\uB2E4: %q", got)
		}
		assertEnglishOutput(t, "size-error", got)
	})

	t.Run("item-error-surfaces", func(t *testing.T) {
		tk := &Task{ID: "1", Status: "done"}
		s := &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/control",
			strings.NewReader(`{"task_ids":["1"],"action":"pause"}`))
		rec := httptest.NewRecorder()
		s.controlTasksBatch(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 = 200 (\uBCF8\uBB38 %q)", rec.Code, rec.Body.String())
		}
		var out struct {
			Items []struct {
				ID    string `json:"id"`
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("\uC751\uB2F5 JSON \uD30C\uC2F1 \uC2E4\uD328: %v (\uBCF8\uBB38 %q)", err, rec.Body.String())
		}
		if len(out.Items) != 1 {
			t.Fatalf("items \uAC1C\uC218 = %d, \uAE30\uB300 = 1", len(out.Items))
		}
		if out.Items[0].OK || out.Items[0].Error != errTaskCtrlTerminalPause {
			t.Fatalf("items[0] = %+v, error \uAE30\uB300 = %q", out.Items[0], errTaskCtrlTerminalPause)
		}
		assertEnglishOutput(t, "item-error", out.Items[0].Error)
	})
}

func TestIntentStateConflictWrapsSentinel(t *testing.T) {
	err := fmt.Errorf(errIntentCtrlStateConflictFmt, db.ErrIntentStateConflict)
	if !errors.Is(err, db.ErrIntentStateConflict) {
		t.Fatalf("errors.Is(.., ErrIntentStateConflict) = false, %%w \uB798\uD551\uC774 \uAE68\uC84C\uC2B5\uB2C8\uB2E4: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "paused") {
		t.Fatalf("enum paused \uAC00 \uBB38\uAD6C\uC5D0 \uBCF4\uC874\uB418\uC9C0 \uC54A\uC558\uC2B5\uB2C8\uB2E4: %q", err.Error())
	}
	assertEnglishOutput(t, "state-conflict", err.Error())
}

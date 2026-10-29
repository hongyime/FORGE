package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"forge/server/distributed"
)

// heartbeatSpy serves only the liveness reads distributedStatus performs.
type heartbeatSpy struct {
	distributed.Queue
	members []string
	kv      map[string]string
}

func (h *heartbeatSpy) SMembers(context.Context, string) ([]string, error) { return h.members, nil }

func (h *heartbeatSpy) Get(_ context.Context, key string) (string, bool, error) {
	v, ok := h.kv[key]
	return v, ok, nil
}

func TestDistributedStatusExposesHeartbeatState(t *testing.T) {
	spy := &heartbeatSpy{
		members: []string{"worker-a"},
		kv: map[string]string{
			"forge:worker:worker-a": `{"ts":1700000000,"status":"busy","last_task":42,"last_error":"boom","tasks_completed":3,"tasks_failed":2}`,
		},
	}
	s := &Server{}
	s.SetDistributed(distributed.NewCoordinator(spy, nil), string(distributed.RoleControl))

	rec := httptest.NewRecorder()
	s.distributedStatus(rec, httptest.NewRequest(http.MethodGet, "/api/distributed/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Heartbeats []distributed.WorkerHeartbeat `json:"heartbeats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Heartbeats) != 1 {
		t.Fatalf("heartbeats = %#v", out.Heartbeats)
	}
	hb := out.Heartbeats[0]
	if hb.Worker != "worker-a" || hb.TS != 1700000000 || hb.Status != "busy" || hb.LastTask != 42 || hb.LastError != "boom" || hb.TasksCompleted != 3 || hb.TasksFailed != 2 {
		t.Fatalf("heartbeat = %#v", hb)
	}
}

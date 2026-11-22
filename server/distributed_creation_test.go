package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"forge/server/distributed"
)

// enqueueSpy records pushed payloads. The embedded nil Queue keeps the methods
// creation never calls compiled.
type enqueueSpy struct {
	distributed.Queue
	mu      sync.Mutex
	payload []string
}

func (e *enqueueSpy) LPush(_ context.Context, _ string, values ...string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.payload = append(e.payload, values...)
	return nil
}

func (e *enqueueSpy) pushed() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.payload...)
}

func (e *enqueueSpy) jobList(t *testing.T) []distributed.Job {
	t.Helper()
	var jobs []distributed.Job
	for _, payload := range e.pushed() {
		raw := strings.SplitN(payload, ":", 2)
		if len(raw) != 2 {
			t.Fatalf("payload %q has no mode", payload)
		}
		id, err := strconv.ParseInt(raw[0], 10, 64)
		if err != nil {
			t.Fatalf("payload %q has no task id: %v", payload, err)
		}
		jobs = append(jobs, distributed.Job{ID: id, Mode: raw[1]})
	}
	return jobs
}

func (e *enqueueSpy) taskIDs(t *testing.T) []int64 {
	t.Helper()
	var ids []int64
	for _, job := range e.jobList(t) {
		if job.Mode != distributed.ModeBootstrap {
			t.Fatalf("job %d mode = %q, want bootstrap", job.ID, job.Mode)
		}
		ids = append(ids, job.ID)
	}
	return ids
}

func newCreationTestServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	// Campaign admissions are durable. Creation tests need an empty admission
	// budget so a prior test's target cannot affect their feed result.
	if _, err := m.pg.Exec(`DELETE FROM campaign_work_items WHERE kind='campaign'`); err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return newAdmissionTestServer(m, nil), m
}

func attachSpy(s *Server, role string) (*distributed.Coordinator, *enqueueSpy) {
	spy := &enqueueSpy{}
	coord := distributed.NewCoordinator(spy, nil)
	s.role = role
	s.SetDistributed(coord, role)
	return coord, spy
}

func cleanupTasks(t *testing.T, m *Manager, ids []int64) {
	t.Helper()
	for _, id := range ids {
		_, _ = m.DeleteTask(strconv.FormatInt(id, 10), DeleteTaskOptions{})
	}
}

func TestCreateTaskEnqueuesOneBootstrapJob(t *testing.T) {
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"enqueue me","goal":"goal"}`))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	ids := spy.taskIDs(t)
	if len(ids) != 1 {
		t.Fatalf("enqueues = %d, want 1", len(ids))
	}
	cleanupTasks(t, m, ids)
}

func TestIntakeEnqueuesOneBootstrapJob(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["enqueue-intake.example.com"]}`))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	ids := spy.taskIDs(t)
	if len(ids) != 1 {
		t.Fatalf("enqueues = %d, want 1", len(ids))
	}
	cleanupTasks(t, m, ids)
}

func TestSpawnTaskEnqueuesOneBootstrapJob(t *testing.T) {
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	tool := s.toolSpawnTask()
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"description":"enqueue spawn","goal":"goal"}`), nil); err != nil {
		t.Fatalf("spawn_task: %v", err)
	}
	ids := spy.taskIDs(t)
	if len(ids) != 1 {
		t.Fatalf("enqueues = %d, want 1", len(ids))
	}
	cleanupTasks(t, m, ids)
}

func TestCreateTaskWithoutProducerDoesNotEnqueue(t *testing.T) {
	for _, role := range []string{"", string(distributed.RoleWorker)} {
		t.Run("role="+role, func(t *testing.T) {
			s, m := newCreationTestServer(t)
			spy := &enqueueSpy{}
			s.role = role
			if role == "" {
				s.SetDistributed(nil, "")
			} else {
				// A worker-only node never receives a producer; attach one anyway
				// to prove the role gate holds on its own.
				s.SetDistributed(distributed.NewCoordinator(spy, nil), role)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(fmt.Sprintf(`{"description":"no producer %s","goal":"goal"}`, role)))
			rec := httptest.NewRecorder()
			s.createTask(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
			}
			if got := spy.pushed(); len(got) != 0 {
				t.Fatalf("enqueued without a producer: %v", got)
			}
			var out struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if id, err := strconv.ParseInt(out.ID, 10, 64); err == nil {
				cleanupTasks(t, m, []int64{id})
			}
		})
	}
}

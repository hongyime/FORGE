package server

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"forge/db"
)

func TestActiveGoalsCreatedQueue(t *testing.T) {
	s, m := newCreationTestServer(t)
	target := fmt.Sprintf("active-goal-%d.example.com", time.Now().UnixNano())

	// Insert an existing task for this target with status='created' and queued=true
	opts := db.TaskCreateOptions{Name: target}
	task, err := m.CreateTaskWithOptions("Existing task", target, opts)
	if err != nil {
		t.Fatalf("CreateTaskWithOptions err: %v", err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	defer cleanupTasks(t, m, []int64{id})

	// Put the target into feed
	path := newTestFeed(t, target+"\n")

	// processFeedOnce should see the target in activeGoals and skip duplicate task creation (returns 0)
	n := s.processFeedOnce(path)
	if n != 0 {
		t.Fatalf("processed = %d, want 0 because target is already an active goal (status='created')", n)
	}
}

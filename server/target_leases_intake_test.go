package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIntakeAttachesTargetLeaseTaskAndHeartbeats(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	target := fmt.Sprintf("lease-intake-%d.example.com", time.Now().UnixNano())

	// Claim lease first (as feed enqueue does)
	won, err := m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil || !won {
		t.Fatalf("ClaimTargetLease won=%v err=%v", won, err)
	}

	// Perform intake via POST /api/intake
	payload := fmt.Sprintf(`{"targets":[%q],"goal":"recon"}`, target)
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(payload))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Created int `json:"created"`
		Targets []struct {
			Target string `json:"target"`
			TaskID string `json:"task_id"`
			Status string `json:"status"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal intake response: %v", err)
	}
	if len(resp.Targets) != 1 || resp.Targets[0].Status != "created" {
		t.Fatalf("intake results = %+v, want status 'created'", resp.Targets)
	}

	taskID, err := strconv.ParseInt(resp.Targets[0].TaskID, 10, 64)
	if err != nil || taskID <= 0 {
		t.Fatalf("invalid taskID from intake: %v", resp.Targets[0].TaskID)
	}
	defer cleanupTasks(t, m, []int64{taskID})

	// Verify target_leases row has task_id attached
	var attachedTaskID int64
	if err := m.pg.QueryRow(`SELECT COALESCE(task_id, 0) FROM target_leases WHERE target = $1 AND kind = $2`, target, "root_domain").Scan(&attachedTaskID); err != nil {
		t.Fatal(err)
	}
	if attachedTaskID != taskID {
		t.Fatalf("expected lease task_id = %d, got %d", taskID, attachedTaskID)
	}

	// Age updated_at
	past := time.Now().Add(-20 * time.Minute)
	if _, err := m.pg.Exec(`UPDATE target_leases SET updated_at = $1 WHERE target = $2 AND kind = $3`, past, target, "root_domain"); err != nil {
		t.Fatal(err)
	}

	// Call HeartbeatTaskLeases
	m.HeartbeatTaskLeases(taskID)

	// Verify updated_at is refreshed
	var updatedAt time.Time
	if err := m.pg.QueryRow(`SELECT updated_at FROM target_leases WHERE target = $1 AND kind = $2`, target, "root_domain").Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	if !updatedAt.After(past) {
		t.Fatalf("expected updated_at (%v) to be refreshed after (%v)", updatedAt, past)
	}

	// Terminate task and verify lease is released even though task goal was "recon" (non-normalizable)
	m.releaseTerminalTargets(resp.Targets[0].TaskID, "failed")
	var leaseState string
	if err := m.pg.QueryRow(`SELECT state FROM target_leases WHERE target = $1 AND kind = $2`, target, "root_domain").Scan(&leaseState); err != nil {
		t.Fatal(err)
	}
	if leaseState != "failed" {
		t.Fatalf("expected lease state to be 'failed' after terminal release, got %q", leaseState)
	}
}

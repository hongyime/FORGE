package server

import (
	"context"
	"testing"

	"forge/notify"
)

func TestOperationalAlertsEmitFailureAndRecoveryOnce(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	s.observeOperationalAlert(context.Background(), "health", "database", "probe failed", true)
	s.observeOperationalAlert(context.Background(), "health", "database", "probe failed", true)
	s.observeOperationalAlert(context.Background(), "health", "database", "probe recovered", false)
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1`, notify.EventOperationalAlert).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("operational event count = %d, want failure plus recovery", count)
	}
}

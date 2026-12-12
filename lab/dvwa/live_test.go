package dvwa

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// requireLiveDVWA skips when no DVWA lab is listening (e.g. CI), instead of
// failing every live test with connection refused.
func requireLiveDVWA(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:4280/login.php", nil)
	if err != nil {
		t.Skipf("DVWA lab probe: %v -- skipping live test", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Skipf("DVWA lab not running at 127.0.0.1:4280 (%v) -- skipping live test", err)
	}
	resp.Body.Close()
}

// TestLiveDVWA tests against a live DVWA container.
// Requires DVWA running at 127.0.0.1:4280
func TestLiveDVWA(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live test in short mode")
	}
	requireLiveDVWA(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pentester := NewPentester(PentestConfig{
		TargetURL: "http://127.0.0.1:4280",
		Level:     "low",
		Timeout:   30 * time.Second,
		Modules:   []string{"Brute Force", "Command Injection", "SQL Injection", "XSS (Reflected)"},
	})

	result, err := pentester.Run(ctx)
	if err != nil {
		t.Fatalf("pentest failed: %v", err)
	}

	t.Logf("Level: %s", result.Level)
	t.Logf("Total: %d, Passed: %d, Failed: %d, Skipped: %d", result.Total, result.Passed, result.Failed, result.Skipped)
	t.Logf("Duration: %v", result.Duration)

	for _, m := range result.Modules {
		t.Logf("  %s: exploited=%v evidence=%v", m.Module, m.Exploited, len(m.Evidence) > 0)
		if m.Error != "" {
			t.Logf("    error: %s", m.Error)
		}
	}

	// At low level, we expect at least 3 modules to be exploitable
	if result.Passed < 3 {
		t.Errorf("Expected at least 3 exploitable modules at low level, got %d", result.Passed)
	}

	// Generate JSON
	json, err := result.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON: %v", err)
	}
	t.Logf("Result JSON:\n%s", string(json))
}

// TestLiveDVWAMedium tests medium level.
func TestLiveDVWAMedium(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live test in short mode")
	}
	requireLiveDVWA(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pentester := NewPentester(PentestConfig{
		TargetURL: "http://127.0.0.1:4280",
		Level:     "medium",
		Timeout:   30 * time.Second,
		Modules:   []string{"SQL Injection", "XSS (Reflected)"},
	})

	result, err := pentester.Run(ctx)
	if err != nil {
		t.Fatalf("pentest failed: %v", err)
	}

	t.Logf("Level: %s, Passed: %d/%d", result.Level, result.Passed, result.Total)

	// Medium level should still have some exploitable modules
	if result.Passed < 1 {
		t.Error("Expected at least 1 exploitable module at medium level")
	}
}

// TestLiveDVWAImpossible tests impossible level.
func TestLiveDVWAImpossible(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live test in short mode")
	}
	requireLiveDVWA(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pentester := NewPentester(PentestConfig{
		TargetURL: "http://127.0.0.1:4280",
		Level:     "impossible",
		Timeout:   30 * time.Second,
		Modules:   []string{"SQL Injection", "XSS (Reflected)"},
	})

	result, err := pentester.Run(ctx)
	if err != nil {
		t.Fatalf("pentest failed: %v", err)
	}

	t.Logf("Level: %s, Passed: %d/%d", result.Level, result.Passed, result.Total)

	// Impossible level should have NO exploitable modules
	if result.Passed > 0 {
		t.Error("Expected 0 exploitable modules at impossible level")
	}
}

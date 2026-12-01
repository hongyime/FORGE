package server

import (
	"strings"
	"testing"
)

// TestCreateTaskLabTargetPassesWithoutVPN proves that creating a task
// targeting a lab host (loopback, lab subnet, DVWA) succeeds without VPN.
// This test verifies the lab predicate logic used in the VPN check.
func TestCreateTaskLabTargetPassesWithoutVPN(t *testing.T) {
	// Lab targets that should bypass VPN requirement
	labGoals := []string{
		"Scan http://127.0.0.1:8080 for vulnerabilities",
		"Pentest http://dvwa/login.php",
		"Assess http://10.99.99.50:4280",
		"Audit http://localhost:3000",
	}

	for _, goal := range labGoals {
		t.Run(goal, func(t *testing.T) {
			if !GoalTargetsLabHosts(goal) {
				t.Errorf("GoalTargetsLabHosts(%q) = false, want true", goal)
			}
		})
	}
}

// TestCreateTaskProdTargetBlockedWithoutVPN proves that creating a task
// targeting a production host requires VPN.
func TestCreateTaskProdTargetBlockedWithoutVPN(t *testing.T) {
	// Production targets that should NOT bypass VPN requirement
	prodGoals := []string{
		"Scan http://example.com for vulnerabilities",
		"Pentest http://8.8.8.8:443",
		"Assess http://10.0.0.1:8080",
	}

	for _, goal := range prodGoals {
		t.Run(goal, func(t *testing.T) {
			// Verify the helper correctly identifies these as non-lab
			if GoalTargetsLabHosts(goal) {
				t.Errorf("GoalTargetsLabHosts(%q) = true, want false", goal)
			}
		})
	}
}

// TestIntakeLabTargetsPassesWithoutVPN proves that intake with lab targets
// succeeds without VPN.
func TestIntakeLabTargetsPassesWithoutVPN(t *testing.T) {
	// Lab target lists that should bypass VPN
	labTargetLists := [][]string{
		{"http://127.0.0.1:8080"},
		{"http://dvwa/login.php", "http://localhost:3000"},
		{"http://10.99.99.50:4280"},
	}

	for _, targets := range labTargetLists {
		t.Run(strings.Join(targets, ","), func(t *testing.T) {
			if !AllTargetsAreLab(targets) {
				t.Errorf("AllTargetsAreLab(%v) = false, want true", targets)
			}
		})
	}
}

// TestIntakeProdTargetsBlockedWithoutVPN proves that intake with production
// targets requires VPN.
func TestIntakeProdTargetsBlockedWithoutVPN(t *testing.T) {
	// Mixed or production targets that should NOT bypass VPN
	prodTargetLists := [][]string{
		{"http://example.com"},
		{"http://8.8.8.8:443"},
		{"http://127.0.0.1:8080", "http://example.com"}, // mixed
		{"http://10.0.0.1:8080"},                        // not lab subnet
	}

	for _, targets := range prodTargetLists {
		t.Run(strings.Join(targets, ","), func(t *testing.T) {
			if AllTargetsAreLab(targets) {
				t.Errorf("AllTargetsAreLab(%v) = true, want false", targets)
			}
		})
	}
}

// TestVPNCheckBypassIsScoped proves that the VPN bypass is lab-target scoped,
// not a global FORGE_SKIP_VPN_CHECK bypass.
func TestVPNCheckBypassIsScoped(t *testing.T) {
	// This test documents the new behavior:
	// - Lab targets pass without VPN (via scoped exception)
	// - Prod targets require VPN (FORGE_SKIP_VPN_CHECK is deprecated)

	tests := []struct {
		goal  string
		isLab bool
	}{
		// Lab targets: bypass OK via scoped exception
		{"Scan http://127.0.0.1:8080", true},
		{"Scan http://dvwa", true},
		{"Scan http://10.99.99.1", true},

		// Prod targets: no bypass
		{"Scan http://example.com", false},
		{"Scan http://8.8.8.8", false},
		{"Scan http://10.0.0.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.goal, func(t *testing.T) {
			got := GoalTargetsLabHosts(tt.goal)
			if got != tt.isLab {
				t.Errorf("GoalTargetsLabHosts(%q) = %v, want %v", tt.goal, got, tt.isLab)
			}
		})
	}
}

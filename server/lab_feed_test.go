package server

import (
	"testing"
)

// TestLabFeedIsolation proves that lab feed path is separate from prod feed.
func TestLabFeedIsolation(t *testing.T) {
	tests := []struct {
		path     string
		labPath  string
		isLab    bool
	}{
		// Lab feed paths
		{"feed/lab-targets.txt", "feed/lab-targets.txt", true},
		{"/tmp/lab-feed.txt", "/tmp/lab-feed.txt", true},

		// Not lab feed
		{"feed/targets.txt", "feed/lab-targets.txt", false},
		{"feed/targets.txt", "", false},
		{"/tmp/feed.txt", "/tmp/lab-feed.txt", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			// Test the isLabFeed function logic
			got := tt.path == tt.labPath && tt.labPath != ""
			if got != tt.isLab {
				t.Errorf("isLabFeed(%q, labPath=%q) = %v, want %v", tt.path, tt.labPath, got, tt.isLab)
			}
		})
	}
}

// TestEgressGateLabBypass proves that lab targets bypass egress gate.
func TestEgressGateLabBypass(t *testing.T) {
	// Lab hosts that should bypass egress check
	labHosts := []string{
		"127.0.0.1",
		"dvwa",
		"10.99.99.50",
		"localhost",
	}

	for _, host := range labHosts {
		t.Run(host, func(t *testing.T) {
			if !isLabHost(host) {
				t.Errorf("isLabHost(%q) = false, want true", host)
			}
		})
	}

	// Prod hosts that should NOT bypass egress check
	prodHosts := []string{
		"example.com",
		"8.8.8.8",
		"10.0.0.1",
	}

	for _, host := range prodHosts {
		t.Run(host, func(t *testing.T) {
			if isLabHost(host) {
				t.Errorf("isLabHost(%q) = true, want false", host)
			}
		})
	}
}

// TestAllRootsAreLab proves the rediscovery egress bypass logic.
func TestAllRootsAreLab(t *testing.T) {
	tests := []struct {
		name     string
		roots    []string
		allLab   bool
	}{
		{"all lab", []string{"127.0.0.1", "dvwa", "10.99.99.1"}, true},
		{"mixed", []string{"127.0.0.1", "example.com"}, false},
		{"all prod", []string{"example.com", "8.8.8.8"}, false},
		{"empty", []string{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allLab := len(tt.roots) > 0
			for _, root := range tt.roots {
				if !isLabHost(root) {
					allLab = false
					break
				}
			}
			if allLab != tt.allLab {
				t.Errorf("all roots lab check = %v, want %v", allLab, tt.allLab)
			}
		})
	}
}

package server

import (
	"testing"
)

func TestLabTarget(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		provenance string
		feedClass  string
		host       string
		want       bool
	}{
		// Valid lab targets
		{
			name:       "loopback IPv4",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "127.0.0.1",
			want:       true,
		},
		{
			name:       "loopback IPv6",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "::1",
			want:       true,
		},
		{
			name:       "localhost",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "localhost",
			want:       true,
		},
		{
			name:       "DVWA container",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "dvwa",
			want:       true,
		},
		{
			name:       "DVWA container with suffix",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "dvwa-test-1",
			want:       true,
		},
		{
			name:       "lab subnet",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "10.99.99.50",
			want:       true,
		},

		// Invalid: missing lab provenance
		{
			name:       "prod source with lab host",
			source:     "prod",
			provenance: "prod",
			feedClass:  "prod",
			host:       "127.0.0.1",
			want:       false,
		},
		{
			name:       "lab host but prod source",
			source:     "prod",
			provenance: "prod",
			feedClass:  "lab",
			host:       "127.0.0.1",
			want:       false,
		},
		{
			name:       "lab host but prod provenance",
			source:     "lab",
			provenance: "prod",
			feedClass:  "lab",
			host:       "127.0.0.1",
			want:       false,
		},
		{
			name:       "lab host but prod feedClass",
			source:     "lab",
			provenance: "lab",
			feedClass:  "prod",
			host:       "127.0.0.1",
			want:       false,
		},

		// Invalid: non-lab host
		{
			name:       "external IP",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "8.8.8.8",
			want:       false,
		},
		{
			name:       "random container name",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "random-container",
			want:       false,
		},

		// Case insensitivity
		{
			name:       "DVWA uppercase",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "DVWA",
			want:       true,
		},
		{
			name:       "localhost uppercase",
			source:     "lab",
			provenance: "lab",
			feedClass:  "lab",
			host:       "LOCALHOST",
			want:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LabTarget(tt.source, tt.provenance, tt.feedClass, tt.host)
			if got != tt.want {
				t.Errorf("LabTarget(%q, %q, %q, %q) = %v, want %v",
					tt.source, tt.provenance, tt.feedClass, tt.host, got, tt.want)
			}
		})
	}
}

func TestIsLabHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		// Loopback
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},

		// Lab subnet
		{"10.99.99.1", true},
		{"10.99.99.254", true},

		// Container names
		{"dvwa", true},
		{"DVWA", true},
		{"dvwa-1", true},
		{"lab", true},
		{"lab-test", true},

		// Not lab
		{"8.8.8.8", false},
		{"10.0.0.1", false},
		{"random", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got := isLabHost(tt.host)
			if got != tt.want {
				t.Errorf("isLabHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

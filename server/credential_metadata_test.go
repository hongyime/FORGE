package server

import "testing"

func TestCredentialFailureMetadata(t *testing.T) {
	for _, tc := range []struct {
		message string
		state   string
		class   string
	}{
		{"cli: authentication failed (CLI not logged in)", "failed", "auth"},
		{"openai: status 402: insufficient balance", "failed", "quota"},
		{"cli: adapter incompatible with installed CLI", "failed", "adapter_incompatible"},
		{"cli: process failure: signal killed", "", "host_resource"},
		{"cli: turn canceled: context deadline exceeded", "", "timeout"},
	} {
		state, class := credentialFailureMetadata(tc.message)
		if state != tc.state || class != tc.class {
			t.Fatalf("credentialFailureMetadata(%q)=%q/%q, want %q/%q", tc.message, state, class, tc.state, tc.class)
		}
	}
}

func TestVerificationFailureMetadataMarksUnknownFailuresFailed(t *testing.T) {
	state, class := verificationFailureMetadata("cli: process failure: signal killed")
	if state != "failed" || class != "host_resource" {
		t.Fatalf("verificationFailureMetadata()=%q/%q, want failed/host_resource", state, class)
	}
}

package server

import (
	"errors"
	"testing"
	"time"

	"forge/agent/cli"
	"forge/db"
)

func TestCLIVerificationAttemptIsRedacted(t *testing.T) {
	p := &db.LLMProfile{
		ID:                    7,
		CLIAdapter:            "codex",
		CredentialSourceRef:   "codex-main",
		Model:                 "default",
		CredentialAccountHint: "user@example.com",
	}
	got := cliVerificationAttempt(p, 1500*time.Millisecond, nil)
	if got.Result != "success" || got.ErrorClass != "" || got.RequestPreview != "" || got.ResponsePreview != "" || got.Worker != "credential_verification" {
		t.Fatalf("successful verification attempt = %+v", got)
	}
	expectedHint := cli.MaskAccountHint(p.CredentialAccountHint)
	if got.AccountHint != expectedHint || got.AccountHint == "" {
		t.Fatalf("expected masked account hint %q, got %q", expectedHint, got.AccountHint)
	}
	got = cliVerificationAttempt(p, time.Second, errors.New("process failure"))
	if got.Result != "failure" || got.ErrorClass != "host_resource" || got.RequestPreview != "" || got.ResponsePreview != "" {
		t.Fatalf("failed verification attempt = %+v", got)
	}
	if got.AccountHint != expectedHint || got.AccountHint == "" {
		t.Fatalf("expected masked account hint on failure too, got %q", got.AccountHint)
	}
}

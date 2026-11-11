package server

import (
	"errors"
	"testing"
	"time"

	"forge/db"
)

func TestCLIVerificationAttemptIsRedacted(t *testing.T) {
	p := &db.LLMProfile{ID: 7, CLIAdapter: "codex", CredentialSourceRef: "codex-main", Model: "default"}
	got := cliVerificationAttempt(p, 1500*time.Millisecond, nil)
	if got.Result != "success" || got.ErrorClass != "" || got.RequestPreview != "" || got.ResponsePreview != "" || got.Worker != "credential_verification" {
		t.Fatalf("successful verification attempt = %+v", got)
	}
	got = cliVerificationAttempt(p, time.Second, errors.New("process failure"))
	if got.Result != "failure" || got.ErrorClass != "host_resource" || got.RequestPreview != "" || got.ResponsePreview != "" {
		t.Fatalf("failed verification attempt = %+v", got)
	}
}

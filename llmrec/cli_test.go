package llmrec

import (
	"context"
	"errors"
	"strings"
	"testing"

	"forge/agent/cli"
)

func TestCLIPreviewBoundsAndRedactsSecretsAndCredentialPaths(t *testing.T) {
	raw := "token=seed-secret /run/forge-cli/codex/auth.json " + strings.Repeat("x", 600)
	got := cliPreview(raw)
	if strings.Contains(got, "seed-secret") || strings.Contains(got, "/run/forge-cli") {
		t.Fatalf("CLI preview leaked sensitive material: %q", got)
	}
	if len(got) > 512 {
		t.Fatalf("preview length=%d, want <=512", len(got))
	}
}

func TestCLIAttemptOutcomeUsesStructuredClasses(t *testing.T) {
	cases := []struct {
		err           error
		result, class string
	}{
		{cli.ErrAuthFailed, "failure", "auth"},
		{cli.ErrQuotaExhausted, "failure", "quota"},
		{cli.ErrAdapterIncompatible, "failure", "adapter_incompatible"},
		{context.DeadlineExceeded, "failure", "timeout"},
		{context.Canceled, "canceled", "canceled"},
		{errors.New("process signal killed"), "failure", "host_resource"},
	}
	for _, tc := range cases {
		if result, class := cliAttemptOutcome(tc.err); result != tc.result || class != tc.class {
			t.Errorf("cliAttemptOutcome(%v)=%q/%q, want %q/%q", tc.err, result, class, tc.result, tc.class)
		}
	}
}

package agent

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"forge/agent/cli"
)

func TestNewProviderRefusesUnreadyCLI(t *testing.T) {
	old := cliReadinessCheck
	defer func() { cliReadinessCheck = old }()
	cliReadinessCheck = func(cli.Options) (cli.Discovery, bool) {
		return cli.Discovery{Name: "codex", Present: true, Configured: true, Remediation: "run: codex login"}, false
	}

	_, err := (Config{Kind: "cli", CLIAdapter: "codex", Model: "m"}).NewProvider()
	if !errors.Is(err, cli.ErrCLINotReady) {
		t.Fatalf("err=%v want ErrCLINotReady", err)
	}
	if !strings.Contains(err.Error(), "run: codex login") {
		t.Fatalf("refusal must carry the remediation: %v", err)
	}
	t.Logf("refused with: %v", err)
}

func TestNewProviderAllowsVerifiedCLI(t *testing.T) {
	old := cliReadinessCheck
	defer func() { cliReadinessCheck = old }()
	cliReadinessCheck = func(cli.Options) (cli.Discovery, bool) {
		return cli.Discovery{Name: "codex", Present: true, Configured: true, Verified: true, Ready: true}, true
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := (Config{Kind: "cli", CLIAdapter: "codex", Model: "m", CLIExePath: exe}).NewProvider(); err != nil {
		t.Fatalf("verified CLI must build a provider: %v", err)
	}
}

func TestCLIConnectionTimeoutUsesProviderDefaultsAndOverrides(t *testing.T) {
	t.Setenv("FORGE_CLI_MODEL_TURN_TIMEOUT_SECONDS", "45")
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "opencode"}); got != 45*time.Second {
		t.Fatalf("override timeout = %v", got)
	}
	t.Setenv("FORGE_CLI_MODEL_TURN_TIMEOUT_SECONDS", "")
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "opencode"}); got != 90*time.Second {
		t.Fatalf("OpenCode timeout = %v", got)
	}
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "codex"}); got != 60*time.Second {
		t.Fatalf("Codex timeout = %v", got)
	}
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "codex", CLITurnTimeout: 12 * time.Second}); got != 12*time.Second {
		t.Fatalf("config timeout = %v", got)
	}
}

func TestCLIVerificationReplyRequiresExactChallengeResponse(t *testing.T) {
	for _, tc := range []struct {
		reply string
		want  bool
	}{
		{reply: "OK", want: true},
		{reply: " ok ", want: true},
		{reply: "", want: false},
		{reply: "OK\nextra", want: false},
		{reply: "authentication succeeded", want: false},
		{reply: "<html>OK</html>", want: false},
	} {
		if got := validCLIVerificationReply(tc.reply); got != tc.want {
			t.Errorf("validCLIVerificationReply(%q) = %v, want %v", tc.reply, got, tc.want)
		}
	}
}

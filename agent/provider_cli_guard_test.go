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

func TestCLIConnectionTimeoutUsesLongerBoundOnlyForAgyBroker(t *testing.T) {
	t.Setenv(cli.AgyBrokerSocketEnv, "/tmp/agy.sock")
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "agy"}); got != 90*time.Second {
		t.Fatalf("AgY broker timeout = %v", got)
	}
	if got := CLIConnectionTimeout(Config{Kind: "cli", CLIAdapter: "codex"}); got != 30*time.Second {
		t.Fatalf("Codex timeout = %v", got)
	}
}

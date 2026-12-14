package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"forge/agent/cli"
)

func runCliBroker(args []string) int {
	fs := flag.NewFlagSet("cli-broker", flag.ContinueOnError)
	adapter := fs.String("cli", "", "adapter name (agy|claude|codex|copilot|opencode|kiro-cli)")
	exe := fs.String("exe", "", "host CLI executable (default: adapter binary)")
	socket := fs.String("socket", "", "unix socket path (default $XDG_RUNTIME_DIR/forge/<cli>-broker.sock)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !cli.IsBrokerAdapter(*adapter) {
		fmt.Fprintf(os.Stderr, "cli-broker: unknown adapter %q (supported: %v)\n", *adapter, cli.BrokerAdapters())
		return 2
	}
	if strings.TrimSpace(*socket) == "" {
		*socket = defaultBrokerSocket(*adapter)
	}
	ctx, stop := signalContext()
	defer stop()
	if err := cli.ServeBroker(ctx, *socket, *adapter, *exe); err != nil {
		fmt.Fprintf(os.Stderr, "cli-broker: %v\n", err)
		return 1
	}
	return 0
}

func defaultBrokerSocket(adapter string) string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "forge", adapter+"-broker.sock")
	}
	return filepath.Join(os.TempDir(), "forge", adapter+"-broker.sock")
}

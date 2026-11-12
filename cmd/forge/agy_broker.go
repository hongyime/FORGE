package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"forge/agent/cli"
)

func runAgyBroker(args []string) int {
	fs := flag.NewFlagSet("agy-broker", flag.ContinueOnError)
	socket := fs.String("socket", defaultAgyBrokerSocket(), "Unix socket for bounded host AgY completions")
	exe := fs.String("exe", "agy", "host AgY executable")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signalContext()
	defer stop()
	if err := cli.ServeAgyBroker(ctx, *socket, *exe); err != nil {
		fmt.Fprintf(os.Stderr, "agy broker: %v\n", err)
		return 1
	}
	return 0
}

func defaultAgyBrokerSocket() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "forge", "agy-broker.sock")
	}
	return filepath.Join(os.TempDir(), "forge", "agy-broker.sock")
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx, cancel
}

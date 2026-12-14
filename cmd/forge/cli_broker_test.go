package main

import "testing"

func TestRunCliBrokerRejectsUnknownAdapter(t *testing.T) {
	if got := runCliBroker([]string{"--cli", "bogus"}); got != 2 {
		t.Fatalf("unknown adapter exit=%d want 2", got)
	}
	if got := runCliBroker(nil); got != 2 {
		t.Fatalf("missing --cli exit=%d want 2", got)
	}
	if got := runCliBroker([]string{"--cli", "codex"}); got != 2 {
		t.Fatalf("codex is not brokerable in BRK-0, exit=%d want 2", got)
	}
}

func TestDefaultBrokerSocketNaming(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if got, want := defaultBrokerSocket("claude"), "/run/user/1000/forge/claude-broker.sock"; got != want {
		t.Fatalf("defaultBrokerSocket=%q want %q", got, want)
	}
	if got, want := defaultBrokerSocket("agy"), "/run/user/1000/forge/agy-broker.sock"; got != want {
		t.Fatalf("agy default socket must keep its existing name: got %q want %q", got, want)
	}
}

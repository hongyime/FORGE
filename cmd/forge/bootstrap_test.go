package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/agent/cli"
)

type bootRecorder struct {
	runCalls      []string
	discoverCalls int
	dialCalls     []string
	copyDirCalls  int
	copyFileCalls int
	mkdirCalls    []string
}

func newFakeBootEnv(rec *bootRecorder, missing map[string]bool) *bootEnv {
	return &bootEnv{
		lookPath: func(name string) (string, error) {
			if missing[name] {
				return "", exec.ErrNotFound
			}
			return filepath.Join("fake", name), nil
		},
		stat: os.Stat,
		run: func(_ context.Context, argv []string, _ string, _ []string, _ time.Duration) error {
			rec.runCalls = append(rec.runCalls, strings.Join(argv, " "))
			return nil
		},
		discover: func(context.Context) ([]cli.Discovery, error) {
			rec.discoverCalls++
			return nil, nil
		},
		dial: func(_ string, addr string, _ time.Duration) error {
			rec.dialCalls = append(rec.dialCalls, addr)
			return nil
		},
		copyDir: func(string, string) error {
			rec.copyDirCalls++
			return nil
		},
		copyFile: func(string, string) error {
			rec.copyFileCalls++
			return nil
		},
		mkdirAll: func(path string) error {
			rec.mkdirCalls = append(rec.mkdirCalls, path)
			return nil
		},
		stdout: io.Discard,
	}
}

func seedBootRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "web", "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.example.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestBootstrapDryRunPlan(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	root := seedBootRoot(t)
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)

	opts := bootOptions{Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)

	want := []string{"preflight", "web", "embed", "binary", "discovery", "config", "start"}
	if len(stages) != len(want) {
		t.Fatalf("got %d stages, want %d", len(stages), len(want))
	}
	for i, id := range want {
		if stages[i].ID != id {
			t.Fatalf("stage %d = %q, want %q", i, stages[i].ID, id)
		}
	}

	var buf bytes.Buffer
	printBootPlan(&buf, stages)
	out := buf.String()
	for _, id := range want {
		if !strings.Contains(out, id) {
			t.Fatalf("plan output missing stage id %q:\n%s", id, out)
		}
	}

	if len(rec.runCalls) != 0 || rec.discoverCalls != 0 || len(rec.dialCalls) != 0 ||
		rec.copyDirCalls != 0 || rec.copyFileCalls != 0 || len(rec.mkdirCalls) != 0 {
		t.Fatalf("dry-run plan executed side effects: %+v", rec)
	}

	name := bootBinaryName()
	var binaryArgv, startArgv []string
	for _, st := range stages {
		switch st.ID {
		case "binary":
			for _, step := range st.Steps {
				if len(step.Argv) > 1 && step.Argv[0] == "go" && step.Argv[1] == "build" {
					binaryArgv = step.Argv
				}
			}
		case "start":
			if len(st.Steps) > 0 {
				startArgv = st.Steps[0].Argv
			}
		}
	}
	if binaryArgv == nil {
		t.Fatal("binary stage has no go build step")
	}
	outIdx := -1
	for i, a := range binaryArgv {
		if a == "-o" {
			outIdx = i
			break
		}
	}
	if outIdx < 0 || outIdx+1 >= len(binaryArgv) {
		t.Fatalf("go build step has no -o target: %v", binaryArgv)
	}
	if got := binaryArgv[outIdx+1]; !strings.HasSuffix(got, name) {
		t.Fatalf("build output = %q, want it to end with %q", got, name)
	}
	if len(startArgv) == 0 {
		t.Fatal("start stage has no argv")
	}
	if got := startArgv[0]; !strings.HasSuffix(got, name) {
		t.Fatalf("start binary = %q, want it to end with %q", got, name)
	}
}

func clearBootDBEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"FORGE_PG_DSN", "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB",
		"POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_SSLMODE",
	} {
		t.Setenv(k, "")
	}
}

func TestBootstrapFailsWithoutDatabaseConfig(t *testing.T) {
	clearBootDBEnv(t)
	root := seedBootRoot(t)
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)

	opts := bootOptions{Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)
	err := runBootPlan(context.Background(), root, opts, stages, env)
	if err == nil {
		t.Fatal("expected preflight failure without database configuration")
	}
	if !strings.Contains(err.Error(), "database configuration not found") {
		t.Fatalf("error = %q, want the missing database configuration hint", err)
	}
	for _, call := range rec.runCalls {
		if strings.Contains(call, "build:static") {
			t.Fatalf("web build ran despite missing database configuration: %s", call)
		}
	}
}

func TestBootstrapAcceptsDotEnvPostgresPassword(t *testing.T) {
	clearBootDBEnv(t)
	root := seedBootRoot(t)
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("POSTGRES_PASSWORD=pw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)

	opts := bootOptions{Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)
	if err := runBootPlan(context.Background(), root, opts, stages, env); err != nil {
		t.Fatalf("runBootPlan: %v", err)
	}
}

func TestBootstrapAcceptsConfigFileDatabase(t *testing.T) {
	clearBootDBEnv(t)
	root := seedBootRoot(t)
	cfg := []byte(`{"database":{"host":"127.0.0.1","user":"forge","dbname":"forge"}}`)
	if err := os.WriteFile(filepath.Join(root, "config.json"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)

	opts := bootOptions{Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)
	if err := runBootPlan(context.Background(), root, opts, stages, env); err != nil {
		t.Fatalf("runBootPlan: %v", err)
	}
}

func TestBootstrapVerboseLogsStagesAndSteps(t *testing.T) {
	clearBootDBEnv(t)
	root := seedBootRoot(t)
	cfg := []byte(`{"database":{"host":"127.0.0.1","user":"forge","dbname":"forge"}}`)
	if err := os.WriteFile(filepath.Join(root, "config.json"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)
	var out bytes.Buffer
	env.stdout = &out

	opts := bootOptions{Verbose: true, NoStart: true, Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)
	if err := runBootPlan(context.Background(), root, opts, stages, env); err != nil {
		t.Fatalf("runBootPlan: %v", err)
	}
	for _, want := range []string{"stage preflight:", "stage web:", "  step: "} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("verbose output missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	opts.Verbose = false
	stages = buildBootPlan(root, opts, env)
	if err := runBootPlan(context.Background(), root, opts, stages, env); err != nil {
		t.Fatalf("runBootPlan: %v", err)
	}
	if strings.Contains(out.String(), "  step: ") || strings.Contains(out.String(), "stage web:") {
		t.Fatalf("non-verbose output leaked verbose lines:\n%s", out.String())
	}
}

func TestBootstrapSkips(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	root := seedBootRoot(t)
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, nil)

	opts := bootOptions{
		SkipWeb:   true,
		SkipBuild: true,
		NoStart:   true,
		Addr:      "127.0.0.1:8787",
		Proxy:     "127.0.0.1:8788",
	}
	stages := buildBootPlan(root, opts, env)

	checks := []struct {
		id     string
		reason string
	}{
		{"web", "--skip-web"},
		{"binary", "--skip-build"},
		{"start", "--no-start"},
	}
	for _, c := range checks {
		found := false
		for _, st := range stages {
			if st.ID != c.id {
				continue
			}
			found = true
			if !st.Skipped {
				t.Fatalf("stage %s not skipped", c.id)
			}
			if st.SkipReason != c.reason {
				t.Fatalf("stage %s reason = %q, want %q", c.id, st.SkipReason, c.reason)
			}
		}
		if !found {
			t.Fatalf("stage %s missing", c.id)
		}
	}
}

func TestBootstrapMissingNpm(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	root := seedBootRoot(t)
	rec := &bootRecorder{}
	env := newFakeBootEnv(rec, map[string]bool{"npm": true})

	opts := bootOptions{Addr: "127.0.0.1:8787", Proxy: "127.0.0.1:8788"}
	stages := buildBootPlan(root, opts, env)

	err := runBootPlan(context.Background(), root, opts, stages, env)
	if err == nil {
		t.Fatal("expected preflight error when npm is missing")
	}
	t.Logf("bootstrap missing npm error: %v", err)
	if !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("error = %q, want it to mention preflight", err)
	}
	for _, call := range rec.runCalls {
		if strings.HasPrefix(call, "npm") {
			t.Fatalf("web command ran despite missing npm: %s", call)
		}
		if strings.Contains(call, "build:static") {
			t.Fatalf("web build ran despite missing npm: %s", call)
		}
	}
}

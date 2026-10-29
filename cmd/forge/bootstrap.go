package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"forge/agent/cli"
)

type bootOptions struct {
	DryRun, SkipWeb, SkipBuild, NoStart, Verbose bool
	Addr, Proxy                                  string
}

type bootStep struct {
	Desc       string
	Argv       []string
	Dir        string
	Env        []string
	Timeout    time.Duration
	Skipped    bool
	SkipReason string
}

type bootStage struct {
	ID, Name   string
	Skipped    bool
	SkipReason string
	Steps      []bootStep
}

type bootEnv struct {
	lookPath func(string) (string, error)
	stat     func(string) (os.FileInfo, error)
	run      func(ctx context.Context, argv []string, dir string, env []string, timeout time.Duration) error
	discover func(ctx context.Context) ([]cli.Discovery, error)
	dial     func(network, addr string, timeout time.Duration) error
	copyDir  func(src, dst string) error
	copyFile func(src, dst string) error
	mkdirAll func(string) error
	stdout   io.Writer
}

func realBootEnv() *bootEnv {
	return &bootEnv{
		lookPath: exec.LookPath,
		stat:     os.Stat,
		run: func(ctx context.Context, argv []string, dir string, env []string, timeout time.Duration) error {
			if len(argv) == 0 {
				return fmt.Errorf("empty command")
			}
			if timeout <= 0 {
				timeout = 10 * time.Minute
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), env...)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				if cctx.Err() == context.DeadlineExceeded {
					return fmt.Errorf("%s: timed out after %s", strings.Join(argv, " "), timeout)
				}
				return fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
			}
			return nil
		},
		discover: func(ctx context.Context) ([]cli.Discovery, error) {
			return cli.DiscoverWithOptions(ctx, cli.DiscoverOptions{Deep: 1}), nil
		},
		dial: func(network, addr string, timeout time.Duration) error {
			c, err := net.DialTimeout(network, addr, timeout)
			if err != nil {
				return err
			}
			return c.Close()
		},
		copyDir:  bootCopyDir,
		copyFile: bootCopyFile,
		mkdirAll: func(path string) error { return os.MkdirAll(path, 0o755) },
		stdout:   os.Stdout,
	}
}

// buildBootPlan is READ-ONLY: only lookPath/stat/os.Getenv.
func buildBootPlan(root string, opts bootOptions, env *bootEnv) []bootStage {
	stages := []bootStage{
		{ID: "preflight", Name: "preflight checks"},
		{ID: "web", Name: "build the web UI", Skipped: opts.SkipWeb, SkipReason: "--skip-web"},
		{ID: "embed", Name: "embed the static UI"},
		{ID: "binary", Name: "build the server binary", Skipped: opts.SkipBuild, SkipReason: "--skip-build"},
		{ID: "discovery", Name: "CLI discovery"},
		{ID: "config", Name: "seed config"},
		{ID: "start", Name: "start the server", Skipped: opts.NoStart, SkipReason: "--no-start"},
	}

	// preflight: both tool probes are required; a missing tool is a skipped
	// step, which runBootPlan turns into a hard error.
	var pre []bootStep
	pre = append(pre, bootToolStep(env, "go toolchain", []string{"go", "version"}, 30*time.Second))
	pre = append(pre, bootToolStep(env, "npm", []string{"npm", "--version"}, 30*time.Second))
	pre = append(pre, bootStep{Desc: "database configuration", Argv: []string{"action:dbconfig"}})
	if !opts.NoStart {
		if dsn := strings.TrimSpace(os.Getenv("FORGE_PG_DSN")); dsn != "" {
			pre = append(pre, bootStep{
				Desc:    "PostgreSQL reachable",
				Argv:    []string{"action:postgres", bootPGHostPort(dsn)},
				Timeout: 5 * time.Second,
			})
		} else {
			pre = append(pre, bootToolStep(env, "docker compose", []string{"docker", "compose", "version"}, 30*time.Second))
		}
	}
	stages[0].Steps = pre

	// web: install deps only when node_modules is absent, then static export.
	webDir := filepath.Join(root, "web")
	var web []bootStep
	if _, err := env.stat(filepath.Join(webDir, "node_modules")); err != nil {
		web = append(web, bootStep{Desc: "install web deps", Argv: []string{"npm", "ci"}, Dir: webDir, Timeout: 30 * time.Minute})
	}
	web = append(web, bootStep{Desc: "build static UI", Argv: []string{"npm", "run", "build:static"}, Dir: webDir, Timeout: 30 * time.Minute})
	stages[1].Steps = web

	stages[2].Steps = []bootStep{{
		Desc: "copy web/out into server/webui/dist",
		Argv: []string{"action:embed"},
	}}

	archDir := filepath.Join("dist", runtime.GOARCH)
	stages[3].Steps = []bootStep{
		{Desc: "create dist dir", Argv: []string{"action:mkdir", archDir}},
		{
			Desc:    "build forge binary",
			Argv:    []string{"go", "build", "-tags", "embedui", "-o", filepath.Join(archDir, bootBinaryName()), "./cmd/forge"},
			Dir:     root,
			Env:     []string{"CGO_ENABLED=0"},
			Timeout: 10 * time.Minute,
		},
	}

	stages[4].Steps = []bootStep{{Desc: "discover agent CLIs", Argv: []string{"action:discovery"}}}
	stages[5].Steps = []bootStep{{Desc: "seed config", Argv: []string{"action:config"}}}
	stages[6].Steps = []bootStep{{
		Desc: "run forge",
		Argv: []string{filepath.Join(root, "dist", runtime.GOARCH, bootBinaryName()), "-addr", opts.Addr, "-proxy", opts.Proxy},
		Dir:  root,
	}}

	return stages
}

// bootBinaryName is the on-disk name of the built server binary. Windows
// requires the .exe suffix to execute the artifact.
func bootBinaryName() string {
	if runtime.GOOS == "windows" {
		return "forge.exe"
	}
	return "forge"
}

// bootDBConfigHint names every place a database config may come from. All
// user-facing output is English.
const bootDBConfigHint = "database configuration not found: set FORGE_PG_DSN, or POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB, or database.* in config.json"

// bootValidateDBConfig mirrors config.PostgresDSN precedence: FORGE_PG_DSN,
// then config.json database.dsn / host+user+dbname, then the compose-style
// POSTGRES_* environment. When no DSN resolves, the docker-compose path also
// accepts POSTGRES_PASSWORD declared in .env. It is READ-ONLY.
func bootValidateDBConfig(root string) error {
	if strings.TrimSpace(os.Getenv("FORGE_PG_DSN")) != "" {
		return nil
	}
	if bootConfigHasDatabase(filepath.Join(root, "config.json")) {
		return nil
	}
	if strings.TrimSpace(os.Getenv("POSTGRES_USER")) != "" || strings.TrimSpace(os.Getenv("POSTGRES_DB")) != "" {
		return nil
	}
	if bootDotEnvHasKey(filepath.Join(root, ".env"), "POSTGRES_PASSWORD") {
		return nil
	}
	return fmt.Errorf("%s", bootDBConfigHint)
}

func bootConfigHasDatabase(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var cfg struct {
		Database struct {
			DSN    string `json:"dsn"`
			Host   string `json:"host"`
			User   string `json:"user"`
			DBName string `json:"dbname"`
		} `json:"database"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return false
	}
	db := cfg.Database
	return strings.TrimSpace(db.DSN) != "" || db.Host != "" || db.DBName != "" || db.User != ""
}

func bootDotEnvHasKey(path, key string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		if strings.Trim(strings.TrimSpace(v), `"'`) != "" {
			return true
		}
	}
	return false
}

func bootToolStep(env *bootEnv, desc string, argv []string, timeout time.Duration) bootStep {
	st := bootStep{Desc: desc, Argv: argv, Timeout: timeout}
	if _, err := env.lookPath(argv[0]); err != nil {
		st.Skipped = true
		st.SkipReason = argv[0] + " not found in PATH"
	}
	return st
}

// bootPGHostPort extracts host:port from a PostgreSQL DSN, accepting both
// URL and keyword=value forms.
func bootPGHostPort(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && u.Host != "" {
		port := u.Port()
		if port == "" {
			port = "5432"
		}
		return net.JoinHostPort(u.Hostname(), port)
	}
	host, port := "127.0.0.1", "5432"
	for _, field := range strings.Fields(dsn) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "host":
			host = v
		case "port":
			port = v
		}
	}
	return net.JoinHostPort(host, port)
}

// action steps are encoded as Argv[0] starting with "action:"; execution switches on it.
func printBootPlan(w io.Writer, stages []bootStage) {
	for i, st := range stages {
		fmt.Fprintf(w, "stage %d/%d %s: %s\n", i+1, len(stages), st.ID, st.Name)
		if st.Skipped {
			fmt.Fprintf(w, "  SKIPPED: %s\n", st.SkipReason)
			continue
		}
		for _, step := range st.Steps {
			if step.Skipped {
				fmt.Fprintf(w, "  SKIPPED: %s\n", step.SkipReason)
				continue
			}
			line := "  WILL RUN: " + bootDisplayArgv(step.Argv)
			if step.Dir != "" {
				line += " (in " + step.Dir + ")"
			}
			fmt.Fprintln(w, line)
		}
	}
}

func runBootPlan(ctx context.Context, root string, opts bootOptions, stages []bootStage, env *bootEnv) error {
	for _, st := range stages {
		if st.Skipped {
			fmt.Fprintf(env.stdout, "stage %s: skipped (%s)\n", st.ID, st.SkipReason)
			continue
		}
		if opts.Verbose {
			fmt.Fprintf(env.stdout, "stage %s: %s\n", st.ID, st.Name)
		}
		for _, step := range st.Steps {
			if step.Skipped {
				if st.ID == "preflight" {
					return fmt.Errorf("%s: %s", st.ID, step.SkipReason)
				}
				continue
			}
			if opts.Verbose {
				fmt.Fprintf(env.stdout, "  step: %s\n", step.Desc)
			}
			if len(step.Argv) > 0 && strings.HasPrefix(step.Argv[0], "action:") {
				if err := bootRunAction(ctx, root, step, env); err != nil {
					return fmt.Errorf("%s: %w", st.ID, err)
				}
				continue
			}
			fmt.Fprintf(env.stdout, "[%s] $ %s\n", st.ID, bootDisplayArgv(step.Argv))
			if err := env.run(ctx, step.Argv, step.Dir, step.Env, step.Timeout); err != nil {
				return fmt.Errorf("%s: %w", st.ID, err)
			}
		}
	}
	return nil
}

func bootRunAction(ctx context.Context, root string, step bootStep, env *bootEnv) error {
	action := strings.TrimPrefix(step.Argv[0], "action:")
	switch action {
	case "dbconfig":
		return bootValidateDBConfig(root)
	case "postgres":
		target := "127.0.0.1:5432"
		if len(step.Argv) > 1 {
			target = step.Argv[1]
		}
		timeout := step.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		if err := env.dial("tcp", target, timeout); err != nil {
			return fmt.Errorf("cannot reach PostgreSQL at %s: %w", target, err)
		}
		fmt.Fprintf(env.stdout, "  PostgreSQL reachable at %s\n", target)
		return nil
	case "embed":
		if err := env.copyDir(filepath.Join(root, "web", "out"), filepath.Join(root, "server", "webui", "dist")); err != nil {
			return fmt.Errorf("copy web/out into server/webui/dist: %w", err)
		}
		fmt.Fprintln(env.stdout, "  embedded static UI")
		return nil
	case "mkdir":
		if len(step.Argv) < 2 {
			return fmt.Errorf("mkdir action needs a path")
		}
		if err := env.mkdirAll(filepath.Join(root, step.Argv[1])); err != nil {
			return err
		}
		fmt.Fprintln(env.stdout, "  created "+step.Argv[1])
		return nil
	case "discovery":
		rows, err := env.discover(ctx)
		if err != nil {
			return err
		}
		ready := 0
		fmt.Fprintf(env.stdout, "  %-14s %-8s %-8s %s\n", "CLI", "PRESENT", "READY", "VERSION")
		for _, row := range rows {
			if row.Ready {
				ready++
			}
			fmt.Fprintf(env.stdout, "  %-14s %-8t %-8t %s\n", row.Name, row.Present, row.Ready, row.Version)
		}
		if ready == 0 {
			fmt.Fprintln(env.stdout, "  no verified CLI found; install and log in to at least one agent CLI before exploring")
		} else {
			fmt.Fprintf(env.stdout, "  %d verified CLI(s)\n", ready)
		}
		return nil
	case "config":
		cfgPath := filepath.Join(root, "config.json")
		if _, err := env.stat(cfgPath); err != nil {
			example := filepath.Join(root, "config.example.json")
			if _, exErr := env.stat(example); exErr == nil {
				if err := env.copyFile(example, cfgPath); err != nil {
					return fmt.Errorf("seed config.json: %w", err)
				}
				fmt.Fprintln(env.stdout, "  seeded config.json from config.example.json")
			} else {
				fmt.Fprintln(env.stdout, "  no config.example.json; skipping config seed")
			}
		} else {
			fmt.Fprintln(env.stdout, "  config.json already present")
		}
		if err := env.mkdirAll(filepath.Join(root, "data")); err != nil {
			return err
		}
		fmt.Fprintln(env.stdout, "  data directory ready")
		return nil
	default:
		return fmt.Errorf("unknown action %q", action)
	}
}

func runBootstrap(args []string) int {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "print the plan without executing anything")
	skipWeb := fs.Bool("skip-web", false, "skip building the web UI")
	skipBuild := fs.Bool("skip-build", false, "skip building the server binary")
	noStart := fs.Bool("no-start", false, "do not start the server after building")
	verbose := fs.Bool("verbose", false, "log each stage as it starts")
	addr := fs.String("addr", "127.0.0.1:8787", "HTTP listen address passed to forge")
	proxy := fs.String("proxy", "127.0.0.1:8788", "traffic proxy address passed to forge")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := bootOptions{
		DryRun:    *dryRun,
		SkipWeb:   *skipWeb,
		SkipBuild: *skipBuild,
		NoStart:   *noStart,
		Verbose:   *verbose,
		Addr:      *addr,
		Proxy:     *proxy,
	}
	root := bootRepoRoot()
	env := realBootEnv()
	stages := buildBootPlan(root, opts, env)
	if opts.DryRun {
		if err := bootValidateDBConfig(root); err != nil {
			fmt.Fprintf(os.Stderr, "bootstrap: preflight: %v\n", err)
			return 1
		}
		printBootPlan(os.Stdout, stages)
		return 0
	}
	if err := runBootPlan(context.Background(), root, opts, stages, env); err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: %v\n", err)
		return 1
	}
	return 0
}

func bootRepoRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return dir
		}
		dir = parent
	}
}

func bootDisplayArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if strings.ContainsAny(a, " \t") {
			parts[i] = fmt.Sprintf("%q", a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

func bootCopyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		return bootCopyFile(path, target)
	})
}

func bootCopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

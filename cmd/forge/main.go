// Command forge runs the FORGE backend: the PostgreSQL-backed asset and
// exploration graph stores, the event-driven exploration engine, and the JSON
// HTTP API consumed by the shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"forge/agent"
	"forge/config"
	"forge/server"
	"forge/server/distributed"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI autonomous penetration testing system")
	fmt.Printf("  version %s  |  %s/%s  |  %s  |  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The body lives in a
// function that can *return* rather than os.Exit past its own defers.
func main() {
	enableUTF8Console()
	if len(os.Args) > 1 && os.Args[1] == "bootstrap" {
		os.Exit(runBootstrap(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "agy-broker" {
		os.Exit(runAgyBroker(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "cli-broker" {
		os.Exit(runCliBroker(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "recipe-sync" {
		os.Exit(runRecipeSync(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "replay" {
		os.Exit(runReplay(os.Args[2:]))
	}
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address (default accepts local connections only; use :8787 to serve other hosts)")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		openUI  = flag.Bool("open", true, "open the dashboard in the default browser when listening on loopback")
	)
	flag.Parse()

	// Operators keep credentials in a gitignored .env next to the checkout, but a
	// plain `forge` process never sees it. Load it before anything reads config;
	// real environment variables always win (see config.LoadDotEnv).
	for _, candidate := range []string{".env", filepath.Join(config.BaseDir(), ".env")} {
		if n, err := config.LoadDotEnv(candidate); err == nil {
			log.Printf("[config] loaded %d variable(s) from %s", n, candidate)
			break
		}
	}
	if err := server.ValidatePlaintextHTTPBind(*addr); err != nil {
		log.Print(err)
		return 1
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" -- resolved against the CWD -- is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] file %s loaded", filepath.Base(cfgPath))
	} else {
		log.Printf("[config] %s not found; using only FORGE_PG_DSN", filepath.Base(cfgPath))
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skills directory: %s", skillDir)
	// The role decides whether this node restores and admits local task runtimes,
	// so it must be known before server.New (restore runs synchronously inside it).
	// An invalid role degrades to standalone rather than silently idling.
	env := config.LoadEnv()
	role, rerr := distributed.ParseRole(env.DistributedRole)
	if rerr != nil {
		log.Printf("[distributed] %v; using %s", rerr, distributed.RoleStandalone)
		role = distributed.RoleStandalone
	}
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir(), string(role))

	// Optional distributed queue: standalone claims and reaps on one node,
	// control enqueues and reaps, worker only claims.
	if env.DistributedEnabled {
		coord, worker, derr := distributed.New(env)
		if derr != nil {
			log.Printf("[distributed] not started: %v", derr)
		} else if coord != nil {
			exec := distributed.ExecutorFunc(func(ctx context.Context, job distributed.Job) error {
				return mgr.AdoptTask(ctx, job.ID, job.Mode)
			})
			coord.Executor = exec
			worker.Executor = exec
			coord.ResetOwner = func(_ context.Context, token string) error {
				return mgr.ResetTaskOwner(token)
			}
			defer coord.Close()
			defer worker.Close()

			if role != distributed.RoleWorker {
				srv.SetDistributed(coord, string(role))
			}
			if role == distributed.RoleStandalone || role == distributed.RoleWorker {
				go func() {
					if err := worker.RunLoop(ctx); err != nil && ctx.Err() == nil {
						log.Printf("[distributed] worker stopped: %v", err)
					}
				}()
			}
			if role == distributed.RoleStandalone || role == distributed.RoleControl {
				go func() {
					if err := coord.ReapLoop(ctx); err != nil && ctx.Err() == nil {
						log.Printf("[distributed] reaper stopped: %v", err)
					}
				}()
			}
			log.Printf("[distributed] enabled role=%s queue=%s", role, distributed.TaskQueueKey)
		}
	}
	if *openUI {
		go openDashboard(*addr)
	}
	srv.WarnIfExposed(*addr)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("FORGE %s backend listening on %s (workers=%d)", version, *addr, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	<-ctx.Done()

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return 0
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

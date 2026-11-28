package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// execCmd is a fully specified child invocation -- everything the runner
// needs to spawn, feed, bound, watch and tear down one process without any
// shell involvement (C contract section 5.1).
type execCmd struct {
	exe       string
	argv      []string
	dir       string
	env       []string
	prompt    string
	maxPrompt int
	maxStdout int
	maxStderr int
	// onLine consumes one stdout line; returning an error aborts the process
	// with that (already classified) error as the terminal outcome.
	onLine func(line string) error
}

// runResult is the terminal picture of one child run. abortErr holds an
// already-classified streaming failure; everything else is classified by
// classifyOutcome against the pool taxonomy.
type runResult struct {
	started        bool
	startErr       error
	abortErr       error
	exitErr        error
	stderrTail     string
	cancelObserved bool
	stdoutOverflow bool
	stderrOverflow bool
}

type runStderr struct {
	tail     string
	overflow bool
}

const (
	stdoutInitBuf   = 64 << 10
	stderrInitBuf   = 64 << 10
	stderrTailCap   = 2048
	maxCLIProcesses = 2
)

// cliProcessSlots is process-wide: profile failover must not multiply one
// worker's subprocesses across adapters. Waiting respects the caller deadline.
var cliProcessSlots = make(chan struct{}, maxCLIProcesses)

func acquireProcessSlot(ctx context.Context, slots chan struct{}) (func(), error) {
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// runProcess drives one child process to completion. It owns every blocking
// edge -- stdin feeding, stdout scanning, stderr draining, process wait --
// guarded by a teardown watcher: cancellation and every classified abort
// kill the process tree immediately, so no scan loop ever needs to poll for
// cancellation. Pipes are created by us (not StdoutPipe/StderrPipe) so no
// racing Wait can close them mid-scan.
func runProcess(ctx context.Context, ec execCmd) runResult {
	rr := runResult{}
	// Client-side prompt bound: buildPrompt already refused overflowing
	// projections; this is the runner-side double check before any spawn.
	if ec.maxPrompt > 0 && len(ec.prompt) > ec.maxPrompt {
		rr.abortErr = fmt.Errorf("%w: prompt exceeds %d bytes (runner guard)", ErrOverflow, ec.maxPrompt)
		return rr
	}
	release, err := acquireProcessSlot(ctx, cliProcessSlots)
	if err != nil {
		rr.startErr = err
		rr.cancelObserved = ctx.Err() != nil
		return rr
	}
	defer release()

	cmd := exec.Command(ec.exe, ec.argv...)
	if ec.dir != "" {
		cmd.Dir = ec.dir
	}
	cmd.Env = ec.env
	cmd.SysProcAttr = childProcAttr()

	var stdoutR, stdoutW, stderrR, stderrW *os.File
	stdinR, stdinW, pipeErr := os.Pipe() // child reads stdinR; we write stdinW
	if pipeErr == nil {
		stdoutR, stdoutW, pipeErr = os.Pipe() // we scan stdoutR; child writes stdoutW
	}
	if pipeErr == nil {
		stderrR, stderrW, pipeErr = os.Pipe() // we scan stderrR; child writes stderrW
	}
	if pipeErr != nil {
		rr.startErr = fmt.Errorf("cli: pipe setup failed: %v", pipeErr)
		closeAll(stdoutR, stdoutW, stderrR, stderrW, stdinR, stdinW)
		return rr
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdinR, stdoutW, stderrW

	if err := cmd.Start(); err != nil {
		rr.startErr = err
		closeAll(stdoutR, stdoutW, stderrR, stderrW, stdinR, stdinW)
		return rr
	}
	rr.started = true
	// The parent's copies of the child-side ends must go: EOF afterwards
	// depends only on the child's lifetime, keeping pipe semantics honest.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()

	var killOnce sync.Once
	kill := func() { killOnce.Do(func() { killTree(cmd) }) }

	done := make(chan struct{})
	defer close(done)
	go func() { // teardown watcher: cancellation must never depend on our scan loop
		select {
		case <-ctx.Done():
			kill()
		case <-done:
		}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	stdinDone := make(chan struct{})
	go func() {
		defer close(stdinDone)
		// EPIPE after teardown is expected and ignored; the child keeps the
		// read end, so a kill unblocks this copy deterministically.
		_, _ = io.Copy(stdinW, strings.NewReader(ec.prompt))
		_ = stdinW.Close()
	}()

	stderrRes := make(chan runStderr, 1)
	go func() {
		var total int
		var b strings.Builder
		sc := bufio.NewScanner(stderrR)
		sc.Buffer(make([]byte, stderrInitBuf), ec.maxStderr)
		for sc.Scan() {
			total += len(sc.Bytes()) + 1
			if ec.maxStderr > 0 && total > ec.maxStderr {
				stderrRes <- runStderr{tail: tailStr(b.String()), overflow: true}
				return
			}
			b.WriteString(sc.Text())
			b.WriteByte('\n')
		}
		overflow := sc.Err() != nil && errors.Is(sc.Err(), bufio.ErrTooLong)
		stderrRes <- runStderr{tail: tailStr(b.String()), overflow: overflow}
	}()

	sc := bufio.NewScanner(stdoutR)
	sc.Buffer(make([]byte, stdoutInitBuf), ec.maxStdout)
	totalOut := 0
scan:
	for sc.Scan() {
		totalOut += len(sc.Bytes()) + 1
		if ec.maxStdout > 0 && totalOut > ec.maxStdout {
			rr.stdoutOverflow = true
			kill()
			break scan
		}
		if ec.onLine != nil {
			if err := ec.onLine(sc.Text()); err != nil {
				rr.abortErr = err
				kill()
				break scan
			}
		}
	}
	if err := sc.Err(); err != nil {
		switch {
		case errors.Is(err, bufio.ErrTooLong):
			rr.stdoutOverflow = true // single line beyond the bound
			kill()
		case ctx.Err() != nil:
			// teardown was handled by the watcher; EOF unblocked the scan
		case rr.abortErr != nil:
			// expected: our own kill closed the pipe
		default:
			rr.abortErr = fmt.Errorf("%w: stdout read failed: %v", ErrProcessFailed, err)
			kill()
		}
	}

	// Terminal rendezvous with a bounded last-mile: after a kill the child
	// is gone; anything past this is pathological and recorded as such.
	select {
	case rr.exitErr = <-waitCh:
	case <-time.After(spawnReapGrace):
		kill()
		select {
		case rr.exitErr = <-waitCh:
		case <-time.After(spawnReapGrace):
			rr.abortErr = fmt.Errorf("%w: child did not exit after teardown", ErrProcessFailed)
		}
	}
	rr.cancelObserved = ctx.Err() != nil

	select {
	case sres := <-stderrRes:
		rr.stderrTail = sres.tail
		rr.stderrOverflow = sres.overflow || rr.stderrOverflow
	case <-time.After(spawnReapGrace):
		// the drainer wraps up on its own once the pipes close; a lost tail
		// in this pathological corner never affects classification decisions
		// that matter (overflow/abort already flagged on rr)
	}
	select {
	case <-stdinDone:
	case <-time.After(spawnReapGrace):
	}

	_ = stdoutR.Close()
	_ = stderrR.Close()
	_ = stdinW.Close()
	return rr
}

// tailStr keeps the last stderrTailCap bytes -- diagnostics tail, not a
// capture store.
func tailStr(s string) string {
	if len(s) > stderrTailCap {
		return s[len(s)-stderrTailCap:]
	}
	return s
}

func closeAll(fs ...*os.File) {
	for _, f := range fs {
		if f != nil {
			_ = f.Close()
		}
	}
}

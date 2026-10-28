//go:build windows

package cli

import (
	"context"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

// childProcAttr keeps CLI console windows off the desktop: FORGE runs as a
// background service; a spawned shell must stay invisible.
func childProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}

// killTree tears the process tree down. taskkill /T /F is the only reliable
// group teardown on Windows (CLIs spawn helper processes of their own);
// Process.Kill covers the direct child even when taskkill is unavailable.
func killTree(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	if tk, err := exec.LookPath("taskkill"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, tk, "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = c.Run() // best-effort tree sweep; the direct kill already applied
	}
}

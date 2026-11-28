//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// childProcAttr puts the child into its own process group so teardown can
// signal the whole tree (CLIs may spawn helper processes).
//
// NOTE: the //go:build tag is load-bearing -- "_posix.go" is not a recognized
// GOOS constraint, so without the tag this file would compile on Windows too
// and conflict with runner_windows.go.
func childProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killTree signals the process GROUP with SIGKILL; the direct Kill stays as
// the fallback for a child that escaped the group (failed Setpgid or
// re-parenting).
func killTree(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

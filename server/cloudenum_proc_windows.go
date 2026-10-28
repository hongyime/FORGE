//go:build windows

package server

import "syscall"

// cloudEnumProcAttr hides the spawned child's console window on Windows.
func cloudEnumProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}

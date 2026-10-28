//go:build !windows

package server

import "syscall"

// cloudEnumProcAttr is a no-op on non-Windows platforms (no console window to hide).
func cloudEnumProcAttr() *syscall.SysProcAttr { return nil }

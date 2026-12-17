//go:build !windows

package acp

import (
	"errors"
	"syscall"
)

func isProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil
}

func isProcessGone(pid int) bool {
	err := syscall.Kill(pid, 0)
	return errors.Is(err, syscall.ESRCH)
}

func forceKillProcess(pid int) {
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

//go:build !windows

package acp

import (
	"os/exec"
	"syscall"
	"time"
)

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup terminates the entire ACP process group (leader + grandchildren).
// Because Setpgid: true makes pgid == cmd.Process.Pid at fork/exec time, we signal
// -pid directly even if the leader PID already exited before Close() ran.
func killProcessGroup(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	pgid := cmd.Process.Pid
	if queried, err := syscall.Getpgid(cmd.Process.Pid); err == nil && queried > 0 {
		pgid = queried
	}
	// Graceful SIGTERM to entire process group first.
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-done:
		// Even after leader exits, ensure any surviving grandchildren in the pgid are terminated.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		return
	case <-time.After(1500 * time.Millisecond):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
}

//go:build windows

package acp

import "os"

func isProcessAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	return err == nil && p != nil
}

func isProcessGone(_ int) bool {
	return true
}

func forceKillProcess(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

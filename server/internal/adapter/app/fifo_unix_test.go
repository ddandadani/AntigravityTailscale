//go:build !windows

package app

import "syscall"

func createTestFIFO(path string) error {
	return syscall.Mkfifo(path, 0o600)
}

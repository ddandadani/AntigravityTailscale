//go:build !windows

package store

import (
	"errors"
	"os"
	"syscall"
)

var ErrLockHeld = errors.New("another pocketd instance holds the lock")

// FileLock represents an exclusive non-blocking process lock on pocketd.lock.
type FileLock struct {
	file *os.File
}

// TryLock acquires an exclusive non-blocking flock on path.
func TryLock(path string) (*FileLock, error) {
	if err := EnsurePrivateDir(filepathDir(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLockHeld
		}
		return nil, err
	}
	return &FileLock{file: f}, nil
}

func (l *FileLock) Unlock() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

func filepathDir(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			if i == 0 {
				return "/"
			}
			return p[:i]
		}
	}
	return "."
}

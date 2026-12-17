package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// EnsurePrivateDir creates dir and tightens its permissions to 0700 on Unix.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// WriteAtomic writes data durably to path via temp file -> Chmod(perm) -> Sync -> Close -> Rename -> dirSync.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := EnsurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	var renameErr error
	attempts := 1
	if runtime.GOOS == "windows" {
		attempts = 5
	}
	for i := 0; i < attempts; i++ {
		renameErr = os.Rename(tmpName, path)
		if renameErr == nil {
			break
		}
		time.Sleep(time.Duration(25*(i+1)) * time.Millisecond)
	}
	if renameErr != nil {
		_ = os.Remove(tmpName)
		return renameErr
	}

	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

// WriteJSONAtomic marshals v as indented JSON and writes it atomically with mode 0600.
func WriteJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteAtomic(path, data, 0o600)
}

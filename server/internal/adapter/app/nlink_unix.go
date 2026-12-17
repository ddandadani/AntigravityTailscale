//go:build !windows

package app

import (
	"io/fs"
	"os"
	"syscall"
)

func hasSingleHardLink(info fs.FileInfo) bool {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Nlink == 1
	}
	return true
}

func hasSingleHardLinkFile(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return hasSingleHardLink(info)
}

func hasSingleHardLinkEntry(_ *os.Root, _ string, info fs.FileInfo) bool {
	return hasSingleHardLink(info)
}

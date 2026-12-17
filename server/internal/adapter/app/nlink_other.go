//go:build windows

package app

import (
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

func hasSingleHardLink(_ fs.FileInfo) bool {
	return true
}

// hasSingleHardLinkFile inspects the open Windows file handle via GetFileInformationByHandle
// to enforce NumberOfLinks == 1 on NTFS hard links just like Unix st.Nlink == 1.
func hasSingleHardLinkFile(f *os.File) bool {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return false
	}
	return info.NumberOfLinks == 1
}

func hasSingleHardLinkEntry(root *os.Root, rel string, _ fs.FileInfo) bool {
	f, err := root.Open(rel)
	if err != nil {
		return false
	}
	defer f.Close()
	return hasSingleHardLinkFile(f)
}

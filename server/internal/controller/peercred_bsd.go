//go:build darwin || freebsd || openbsd || netbsd

package controller

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// verifyUnixPeerUID validates that the connecting Unix socket peer belongs to the same OS user.
func verifyUnixPeerUID(conn net.Conn) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return true
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var allowed bool
	_ = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err == nil && int(cred.Uid) == os.Getuid() {
			allowed = true
		}
	})
	return allowed
}

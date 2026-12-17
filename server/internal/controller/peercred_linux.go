//go:build linux

package controller

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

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
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && int(cred.Uid) == os.Getuid() {
			allowed = true
		}
	})
	return allowed
}

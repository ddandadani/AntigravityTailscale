//go:build !darwin && !freebsd && !openbsd && !netbsd && !linux

package controller

import "net"

func verifyUnixPeerUID(_ net.Conn) bool {
	return true
}

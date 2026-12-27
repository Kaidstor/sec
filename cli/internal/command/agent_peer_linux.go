//go:build linux

package command

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func sameUIDPeer(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var allowed bool
	_ = rc.Control(func(fd uintptr) {
		cred, cerr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if cerr == nil && cred.Uid == uint32(os.Getuid()) {
			allowed = true
		}
	})
	return allowed
}

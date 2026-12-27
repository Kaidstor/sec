//go:build !darwin && !linux && !windows

package command

import "net"

// На прочих Unix права доступа гарантированы каталогом 0700 и сокетом 0600.
func sameUIDPeer(net.Conn) bool { return true }

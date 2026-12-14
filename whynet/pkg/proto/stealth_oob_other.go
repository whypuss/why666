//go:build !linux

package proto

import "net"

func wrapStealthOOB(s *StealthPacketConn, _ net.PacketConn) net.PacketConn {
	return s
}

//go:build !unix

package proto

import "net"

func isConnAlive(conn net.Conn) bool {
	return conn != nil
}

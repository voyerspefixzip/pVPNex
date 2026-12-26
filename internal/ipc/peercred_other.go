//go:build !linux

package ipc

import (
	"fmt"
	"net"
)

// PeerCredentials identifies the process on the other end of a Unix socket.
// Only Linux implements SO_PEERCRED here; other platforms just compile the
// IPC wire package for local tests.
type PeerCredentials struct {
	UID uint32
	GID uint32
}

// PeerCredentialsFromConn is unsupported outside Linux.
func PeerCredentialsFromConn(conn net.Conn) (PeerCredentials, error) {
	return PeerCredentials{}, fmt.Errorf("peer credential verification is only supported on Linux")
}

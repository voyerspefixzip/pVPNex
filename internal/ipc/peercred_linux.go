//go:build linux

package ipc

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// PeerCredentials identifies the process on the other end of a Unix socket.
type PeerCredentials struct {
	UID uint32
	GID uint32
}

// PeerCredentialsFromConn reads SO_PEERCRED from a connected Unix socket.
// Kernel-provided credentials cannot be forged by the peer process.
func PeerCredentialsFromConn(conn net.Conn) (PeerCredentials, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCredentials{}, fmt.Errorf("not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCredentials{}, fmt.Errorf("get syscall conn: %w", err)
	}
	var ucred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCredentials{}, fmt.Errorf("control socket: %w", err)
	}
	if credErr != nil {
		return PeerCredentials{}, fmt.Errorf("SO_PEERCRED: %w", credErr)
	}
	if ucred == nil {
		return PeerCredentials{}, fmt.Errorf("SO_PEERCRED returned no credentials")
	}
	return PeerCredentials{UID: ucred.Uid, GID: ucred.Gid}, nil
}

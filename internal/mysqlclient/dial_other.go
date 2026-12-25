//go:build !linux

package mysqlclient

import (
	"context"
	"net"
	"os"
)

// CSM only runs as a service on Linux.
func dialSocketAsSite(ctx context.Context, path string) (net.Conn, error) {
	if os.Geteuid() == 0 {
		return nil, errUntrustedSocket
	}
	return new(net.Dialer).DialContext(ctx, "unix", path)
}

// Only Linux has the peer credential check used by the daemon.
func trustedSocketPeer(net.Conn) bool { return os.Geteuid() != 0 }

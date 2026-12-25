//go:build !linux

package mysqlclient

import (
	"context"
	"net"
)

// CSM only runs as a service on Linux.
func dialSocketAsSite(ctx context.Context, path string) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, "unix", path)
}

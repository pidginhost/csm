package mysqlclient

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

// An account chooses the server its site uses. A packet of the largest size
// says that the same one goes on in the next.
func TestConnectionIsBoundedInsideOnePacket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var sent atomic.Int64
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				body := make([]byte, 1<<24-1)
				body[0] = 10 // the protocol version, for a server greeting
				for seq := range 8 {
					if _, writeErr := conn.Write([]byte{0xff, 0xff, 0xff, byte(seq)}); writeErr != nil {
						return
					}
					n, writeErr := conn.Write(body)
					sent.Add(int64(n))
					if writeErr != nil {
						return
					}
				}
			}()
		}
	}()
	creds := Creds{User: "site", Host: listener.Addr().String()}
	const limit = 1 << 20
	err = withAccount(t.Context(), creds, limit, func(ctx context.Context, db *sql.DB) error {
		_, queryErr := runQuery(ctx, db, "SELECT 1")
		return queryErr
	})
	if !errors.Is(err, ErrResultTooLarge) {
		t.Errorf("err = %v", err)
	}
	t.Logf("sent %d bytes, err = %v", sent.Load(), err)
	// The kernel buffers what the client did not read.
	if got := sent.Load(); got > 1<<24 {
		t.Errorf("the client took %d bytes, the limit is %d", got, limit)
	}
}

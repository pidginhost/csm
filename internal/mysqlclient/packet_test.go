package mysqlclient

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// The driver grows its read buffer as soon as it sees four header bytes.
func TestPacketLengthNeedsPayload(t *testing.T) {
	first := packet(1, "\x01") + packet(2, column("v")) + packet(3, eofPacket)
	for _, tc := range []struct {
		name, command, prefix, partial string
	}{
		{"greeting", "", "", "\xfe\xff\xff\x00"},
		{"result", "\x03SELECT 1", "", "\xfe\xff\xff\x01\x01"},
		{"prepare", "\x16SELECT ?", "", "\xfe\xff\xff\x01" + prepareOK(1)[4:]},
		{"row", "\x03SELECT 1", first, "\xff\xff\xff\x04short"},
		{"partial chunk", "\x03SELECT 1", first, "\xff\xff\xff\x04" + strings.Repeat("x", 65536)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range []int{8192, maxResultBytes} {
				raw := strings.NewReader(tc.prefix + tc.partial)
				ctx, abort := context.WithCancelCause(t.Context())
				defer abort(nil)
				conn := newQueryConn(ctx, streamConn{stream: raw}, limit, abort)
				if tc.command != "" {
					if _, err := conn.Write([]byte(packet(0, tc.command))); err != nil {
						t.Fatal(err)
					}
				}
				got, err := io.ReadAll(conn)
				if string(got) != tc.prefix {
					t.Errorf("limit %d: delivered %d bytes, want %d", limit, len(got), len(tc.prefix))
				}
				if limit == maxResultBytes {
					if !errors.Is(err, io.ErrUnexpectedEOF) || context.Cause(ctx) != nil {
						t.Errorf("short payload: %v, cause %v", err, context.Cause(ctx))
					}
				} else if !errors.Is(err, ErrResultTooLarge) || !errors.Is(context.Cause(ctx), ErrResultTooLarge) {
					t.Errorf("over budget: %v, cause %v", err, context.Cause(ctx))
				}
			}
		})
	}
}

func TestSplitTextRow(t *testing.T) {
	for _, size := range []int{maxPacketBody - 4, maxPacketBody + 1} {
		var prefix []byte
		if size < maxPacketBody {
			prefix = []byte{0xfd, byte(size), byte(size >> 8), byte(size >> 16)}
		} else {
			prefix = binary.LittleEndian.AppendUint64([]byte{0xfe}, uint64(size))
		}
		value := strings.Repeat("x", size)
		split := maxPacketBody - len(prefix)
		var stream strings.Builder
		stream.Grow(size + 256)
		stream.WriteString(greeting("mysql_native_password", false, false) + packet(2, okPacket))
		stream.WriteString(packet(1, "\x01") + packet(2, column("v")) + packet(3, eofPacket))
		stream.WriteString("\xff\xff\xff\x04")
		stream.Write(prefix)
		stream.WriteString(value[:split])
		stream.WriteString(packet(5, value[split:]) + packet(6, eofPacket))
		ctx, db := replyDB(t, stream.String())
		var got string
		if err := db.QueryRowContext(ctx, "SELECT v").Scan(&got); err != nil || got != value {
			t.Fatalf("row of %d bytes: got %d bytes, err %v", size, len(got), err)
		}
	}
}

func TestSplitOKBeforeResult(t *testing.T) {
	var stream strings.Builder
	stream.Grow(maxPacketBody + 256)
	stream.WriteString(greeting("mysql_native_password", false, false) + packet(2, okPacket))
	stream.WriteString("\xff\xff\xff\x01" + okMoreFollow)
	stream.WriteString(strings.Repeat("x", maxPacketBody-len(okMoreFollow)))
	stream.WriteString(packet(2, hugeCount))
	stream.WriteString(packet(3, "\x01") + packet(4, column("v")) + packet(5, eofPacket))
	stream.WriteString(packet(6, "\x01v") + packet(7, eofPacket))
	ctx, db := replyDB(t, stream.String())
	var got string
	if err := db.QueryRowContext(ctx, "CALL p()").Scan(&got); err != nil || got != "v" {
		t.Fatalf("got %q, err %v, cause %v", got, err, context.Cause(ctx))
	}
}

func TestPooledCommandBudget(t *testing.T) {
	first := packet(1, okPacket)
	raw := strings.NewReader(first + first + packet(1, okPacket+"xxxx"))
	conn := pooledQueryConn{newQueryConn(t.Context(), streamConn{stream: raw}, len(first)+3, nil)}
	for i := range 3 {
		if _, err := conn.Write([]byte(packet(0, "\x03SET x"))); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(first))
		n, err := io.ReadFull(conn, buf)
		if i < 2 {
			if err != nil || string(buf) != first {
				t.Fatalf("command %d: read %d bytes, err %v", i, n, err)
			}
			if _, idleErr := conn.SyscallConn(); idleErr == nil {
				t.Fatal("idle check missed buffered data")
			}
		} else if n != 0 || !errors.Is(err, ErrResultTooLarge) {
			t.Fatalf("over budget: read %d bytes, err %v", n, err)
		}
	}
}

func TestTruncatedPacketDuringDrain(t *testing.T) {
	first := packet(1, "\x01") + packet(2, column("v")) + packet(3, eofPacket) +
		packet(4, "\x01v") + packet(5, "\xfe\x00\x00\x0a\x00")
	login := greeting("mysql_native_password", false, false) + packet(2, okPacket)
	ctx, db := replyDB(t, login+first+"\xfe\xff\xff\x06short")
	rows, err := runQuery(ctx, db, "CALL p()")
	if rows != nil || !errors.Is(err, mysql.ErrInvalidConn) {
		t.Fatalf("got %d rows and %v after a truncated result", len(rows), err)
	}
}

func adminServer(t *testing.T, replies ...string) {
	t.Helper()
	resetRootForTest(t)
	server := fakeServer(t, "", replies...)
	path := filepath.Join(t.TempDir(), "client.cnf")
	writeRootCnf(t, path, "[client]\nhost="+server.Host+"\n")
	SetRootCnfPath(path)
}

func TestAdminColumnLimit(t *testing.T) {
	t.Run("exec", func(t *testing.T) {
		adminServer(t, resultSet(4097))
		_, err := (RootSchema{Name: "site"}).Exec(t.Context(), "SELECT 1")
		if !errors.Is(err, ErrResultTooLarge) {
			t.Fatalf("administrator exec: %v", err)
		}
	})
	t.Run("query", func(t *testing.T) {
		adminServer(t, resultSet(1), resultSet(4096), resultSet(4097))
		for _, count := range []int{1, 4096} {
			rows, err := RootQuery(t.Context(), "SELECT 1")
			if err != nil || len(rows) != 1 || rows[0] != "v"+strings.Repeat("\tv", count-1) {
				t.Fatalf("%d columns: %d rows, err %v", count, len(rows), err)
			}
		}
		if _, err := RootQuery(t.Context(), "SELECT 1"); !errors.Is(err, mysql.ErrInvalidConn) {
			t.Fatalf("pooled connection with 4097 columns: %v", err)
		}
	})
}

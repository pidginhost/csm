package mysqlclient

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// Feed the real driver a complete exchange, including packets that the
// connection can buffer before the driver has sent the next command.
func replyDB(t *testing.T, stream string) (context.Context, *sql.DB) {
	t.Helper()
	ctx, abort := context.WithCancelCause(t.Context())
	t.Cleanup(func() { abort(nil) })
	cfg := mysql.NewConfig()
	cfg.User = "site"
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		return newQueryConn(ctx, streamConn{stream: strings.NewReader(stream)}, maxResultBytes, abort), nil
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { _ = db.Close() })
	return ctx, db
}

func greeting(plugin string, modernEOF, cache bool) string {
	flags := uint32(0x000a8201)
	var extended uint32
	if modernEOF {
		flags |= 1 << 24
	}
	if cache {
		flags &^= 1
		extended = 1 << 4
	}
	body := []byte("\x0a8.0.0\x00\x01\x00\x00\x00saltsalt\x00")
	body = binary.LittleEndian.AppendUint16(body, uint16(flags))
	body = append(body, 45, 2, 0)
	body = binary.LittleEndian.AppendUint16(body, uint16(flags>>16))
	body = append(body, 21, 0, 0, 0, 0, 0, 0)
	body = binary.LittleEndian.AppendUint32(body, extended)
	return packet(0, string(body)+"saltsaltsalt\x00"+plugin+"\x00")
}

func prepareOK(columns uint16) string {
	body := binary.LittleEndian.AppendUint16([]byte("\x00\x01\x00\x00\x00"), columns)
	return packet(1, string(body)+"\x01\x00\x00\x00\x00")
}

// With MariaDB metadata caching the driver reserves columns during Prepare,
// before the statement is executed.
func TestPrepareColumnLimit(t *testing.T) {
	for _, count := range []uint16{maxColumns, maxColumns + 1} {
		var stream strings.Builder
		stream.WriteString(greeting("mysql_native_password", true, true) + packet(2, okPacket))
		stream.WriteString(prepareOK(count) + packet(2, column("?")))
		for i := range count {
			stream.WriteString(packet(byte(i+3), column("v")))
		}
		ctx, db := replyDB(t, stream.String())
		stmt, err := db.PrepareContext(ctx, "SELECT ?")
		if stmt != nil {
			_ = stmt.Close()
		}
		if count == maxColumns {
			if err != nil || context.Cause(ctx) != nil {
				t.Errorf("prepare at limit: %v, cause %v", err, context.Cause(ctx))
			}
		} else if err == nil || !errors.Is(context.Cause(ctx), ErrResultTooLarge) {
			t.Errorf("prepare above limit: %v, cause %v", err, context.Cause(ctx))
		}
	}
}

func TestCachedExecuteColumnLimit(t *testing.T) {
	login := greeting("mysql_native_password", true, true) + packet(2, okPacket)
	prepared := prepareOK(1) + packet(2, column("?")) + packet(3, column("v"))
	count := binary.LittleEndian.AppendUint16([]byte{0xfc}, maxColumns+1)
	for _, op := range []string{"query", "exec"} {
		t.Run(op, func(t *testing.T) {
			ctx, db := replyDB(t, login+prepared+packet(1, string(count)+"\x01"))
			var err error
			if op == "exec" {
				_, err = db.ExecContext(ctx, "SELECT ?", 1)
			} else {
				_, err = runQuery(ctx, db, "SELECT ?", 1)
			}
			if err == nil || !errors.Is(context.Cause(ctx), ErrResultTooLarge) {
				t.Errorf("execute above limit: %v, cause %v", err, context.Cause(ctx))
			}
		})
	}
}

// The driver skips the results after the first one without making room for
// their columns, so their count is not checked. These would panic otherwise.
func TestLaterResultsTakeNoMemory(t *testing.T) {
	const eofMore = "\xfe\x00\x00\x0a\x00"
	const endMore = eofMore + "\x00\x00"
	for _, tc := range []struct {
		name                     string
		modern, cached, prepared bool
		first, next              string
	}{
		{"legacy", false, false, false,
			packet(1, "\x01") + packet(2, column("v")) + packet(3, eofPacket) + packet(4, "\x01v") + packet(5, eofMore),
			packet(6, hugeCount)},
		{"modern", true, false, false,
			packet(1, "\x01") + packet(2, column("v")) + packet(3, endMore),
			packet(4, okMoreFollow) + packet(5, hugeCount)},
		{"prepared", true, false, true,
			packet(1, "\x01") + packet(2, column("v")) + packet(3, "\x00\x00\x01v") + packet(4, endMore),
			packet(5, hugeCount)},
		{"cached", false, true, true,
			packet(1, "\x01\x00") + packet(2, eofPacket) + packet(3, eofMore),
			packet(4, hugeCount+"\x01")}, // MariaDB includes a metadata flag after each count.
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := greeting("mysql_native_password", tc.modern, tc.cached) + packet(2, okPacket)
			query := "CALL p()"
			var args []any
			if tc.prepared {
				query = "CALL p(?)"
				args = []any{1}
				stream += prepareOK(1) + packet(2, column("?"))
				if tc.modern {
					stream += packet(3, column("v"))
				} else {
					stream += packet(3, eofPacket) + packet(4, column("v")) + packet(5, eofPacket)
				}
			}
			for _, op := range []string{"query", "exec"} {
				t.Run(op, func(t *testing.T) {
					ctx, db := replyDB(t, stream+tc.first+tc.next)
					var err error
					if op == "exec" {
						_, err = db.ExecContext(ctx, query, args...)
					} else {
						rows, queryErr := db.QueryContext(ctx, query, args...)
						if queryErr != nil {
							t.Fatal(queryErr)
						}
						if _, scanErr := collectRows(rows, maxResultBytes); scanErr != nil {
							t.Error(scanErr)
						}
						err = rows.Close()
					}
					// The stream ends before the next result's first column.
					if !errors.Is(err, mysql.ErrInvalidConn) || context.Cause(ctx) != nil {
						t.Errorf("draining later results: %v, cause %v", err, context.Cause(ctx))
					}
				})
			}
		})
	}
}

func TestLoginAndTextRows(t *testing.T) {
	const native = "mysql_native_password"
	const caching = "caching_sha2_password"
	for name, login := range map[string]string{
		"switch":    greeting(native, false, false) + packet(2, "\xfe"+native+"\x00saltsaltsaltsaltsalt\x00") + packet(4, okPacket),
		"fast auth": greeting(caching, false, false) + packet(2, "\x01\x03") + packet(3, okPacket),
		"switch then fast auth": greeting(native, false, false) + packet(2, "\xfe"+caching+"\x00saltsaltsaltsaltsalt\x00") +
			packet(4, "\x01\x03") + packet(5, okPacket),
	} {
		t.Run(name, func(t *testing.T) {
			value := strings.Repeat("x", 4097)
			ctx, db := replyDB(t, login+packet(1, "\x01")+packet(2, column("v"))+packet(3, eofPacket)+
				packet(4, "\xfc\x01\x10"+value)+packet(5, eofPacket))
			var got string
			if err := db.QueryRowContext(ctx, "SELECT v").Scan(&got); err != nil || got != value {
				t.Fatalf("got %d bytes, err %v", len(got), err)
			}
		})
	}
}

package mysqlclient

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func packet(seq byte, body string) string {
	n := len(body)
	return string([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}) + body
}

const (
	okPacket     = "\x00\x00\x00\x02\x00\x00\x00"
	okMoreFollow = "\x00\x00\x00\x0a\x00\x00\x00"
	eofPacket    = "\xfe\x00\x00\x02\x00"
	// Too many for any slice, so an unchecked count panics and does not
	// take the memory of the test host.
	hugeCount = "\xfe\xff\xff\xff\xff\xff\xff\xff\x3f"
)

// fakeServer logs every client in, sends afterLogin with the login reply and
// answers each command with the next reply.
func fakeServer(t *testing.T, afterLogin string, replies ...string) Creds {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	readPacket := func(conn net.Conn) error {
		header := make([]byte, 4)
		if _, err := io.ReadFull(conn, header); err != nil {
			return err
		}
		_, err := io.CopyN(io.Discard, conn, int64(header[0])|int64(header[1])<<8|int64(header[2])<<16)
		return err
	}
	serve := func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		greeting := "\x0a8.0.0\x00" + "\x01\x00\x00\x00" + "saltsalt\x00" + "\x00\x82" + "\x2d" + "\x02\x00" +
			"\x08\x00" + "\x15" + strings.Repeat("\x00", 10) + "saltsaltsalt\x00" + "mysql_native_password\x00"
		if _, err := io.WriteString(conn, packet(0, greeting)); err != nil || readPacket(conn) != nil {
			return
		}
		if _, err := io.WriteString(conn, packet(2, okPacket)+afterLogin); err != nil {
			return
		}
		for _, reply := range replies {
			if readPacket(conn) != nil {
				return
			}
			if _, err := io.WriteString(conn, reply); err != nil {
				return
			}
		}
		_ = readPacket(conn)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return Creds{User: "site", Host: listener.Addr().String()}
}

func column(name string) string {
	return "\x03def\x00\x00\x00" + string([]byte{byte(len(name))}) + name + "\x00" +
		"\x0c\x2d\x00\xff\x00\x00\x00\xfd\x00\x00\x00\x00\x00"
}

func resultSet(columns int) string {
	var b strings.Builder
	seq := byte(1)
	add := func(body string) { b.WriteString(packet(seq, body)); seq++ }
	add(string([]byte{0xfc, byte(columns), byte(columns >> 8)}))
	for range columns {
		add(column("c"))
	}
	add(eofPacket)
	add(strings.Repeat("\x01v", columns))
	add(eofPacket)
	return b.String()
}

// The driver makes room for as many columns as the reply claims to have.
func TestClaimedColumnCountIsBounded(t *testing.T) {
	overLimit := string([]byte{0xfc, byte((maxColumns + 1) & 0xff), byte((maxColumns + 1) >> 8)})
	for name, tc := range map[string]struct {
		afterLogin string
		replies    []string
		args       []any
	}{
		"first reply":             {replies: []string{packet(1, hugeCount)}},
		"just over":               {replies: []string{packet(1, overLimit)}},
		"negative":                {replies: []string{packet(1, "\xfe"+strings.Repeat("\xff", 8))}},
		"after an empty one":      {replies: []string{packet(1, okMoreFollow) + packet(2, hugeCount)}},
		"after two bytes of zero": {replies: []string{packet(1, okMoreFollow) + packet(2, "\xfc\x00\x00") + packet(3, hugeCount)}},
		"after three":             {replies: []string{packet(1, okMoreFollow) + packet(2, "\xfd\x00\x00\x00") + packet(3, hugeCount)}},
		"after eight":             {replies: []string{packet(1, okMoreFollow) + packet(2, "\xfe"+strings.Repeat("\x00", 8)) + packet(3, hugeCount)}},
		"sent early":              {afterLogin: packet(1, hugeCount), replies: []string{""}},
		"prepared": {args: []any{1}, replies: []string{
			packet(1, "\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00") + packet(2, column("?")) + packet(3, eofPacket),
			packet(1, hugeCount),
		}},
		"split packet": {replies: []string{
			"\xff\xff\xff\x01" + okMoreFollow + strings.Repeat("\x00", 1<<24-1-len(okMoreFollow)) +
				packet(2, "\x01") + packet(3, hugeCount),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			creds := fakeServer(t, tc.afterLogin, tc.replies...)
			if _, err := PerAccountQuery(t.Context(), creds, "SELECT ?", tc.args...); !errors.Is(err, ErrResultTooLarge) {
				t.Errorf("query: err = %v", err)
			}
		})
	}
}

func TestLargestResultStillArrives(t *testing.T) {
	for _, columns := range []int{1, maxColumns} {
		rows, err := PerAccountQuery(t.Context(), fakeServer(t, "", resultSet(columns)), "SELECT 1")
		if err != nil || len(rows) != 1 || strings.Count(rows[0], "v") != columns {
			t.Errorf("%d columns: %d rows, err = %v", columns, len(rows), err)
		}
	}
}

// One connection answers more than one command.
func TestColumnLimitCoversLaterCommands(t *testing.T) {
	creds := fakeServer(t, "", packet(1, okPacket), resultSet(2), packet(1, hugeCount))
	err := withAccount(t.Context(), creds, maxResultBytes, func(ctx context.Context, db *sql.DB) error {
		conn, err := db.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if _, err = conn.ExecContext(ctx, "SET x"); err != nil {
			t.Errorf("exec: %v", err)
		}
		var a, b string
		if err = conn.QueryRowContext(ctx, "SELECT 2").Scan(&a, &b); err != nil || a+b != "vv" {
			t.Errorf("query: %q %q, err = %v", a, b, err)
		}
		rows, err := conn.QueryContext(ctx, "SELECT 3")
		if err == nil {
			err = rows.Close()
		}
		return err
	})
	if !errors.Is(err, ErrResultTooLarge) {
		t.Errorf("err = %v", err)
	}
}

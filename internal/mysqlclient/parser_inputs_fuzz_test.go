package mysqlclient

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func FuzzDatabaseHost(f *testing.F) {
	f.Add("db.example:3307", uint16(3306))
	f.Add("[2001:db8::1]:3307", uint16(3306))
	f.Add("2001:db8::1", uint16(1))
	f.Add("localhost:/run/mysqld/mysqld.sock", uint16(0))
	f.Add("db.example:", uint16(0))
	f.Add("a:/b:/", uint16(0))
	f.Add("", uint16(0))
	f.Fuzz(func(t *testing.T, host string, port uint16) {
		if name, socket, ok := splitHostSocket(host); ok {
			if name+":"+socket != host || !strings.HasPrefix(socket, "/") {
				t.Fatalf("%q split into %q and socket %q", host, name, socket)
			}
		} else if name != "" || socket != "" {
			t.Fatalf("%q refused with %q and %q", host, name, socket)
		}

		const fallback = 65000
		name, got := splitHostPort(host, fallback)
		if !strings.Contains(host, name) {
			t.Fatalf("name %q from %q", name, host)
		}
		if got != fallback && !strings.Contains(host, ":") {
			t.Fatalf("port %d from %q", got, host)
		}
		if strings.ContainsAny(host, "[]") {
			return
		}
		joined := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
			want := ip.Unmap().String()
			if port != 3306 {
				want = net.JoinHostPort(want, strconv.Itoa(int(port)))
			}
			if got := DatabaseHostNames(joined)[0]; got != want {
				t.Fatalf("server for %q = %q, want %q", joined, got, want)
			}
		}
		if name, got := splitHostPort(joined, fallback); name != host || got != int(port) {
			t.Fatalf("%q split into %q and %d", joined, name, got)
		}
	})
}

// streamConn is a server that sends one fixed stream.
type streamConn struct {
	net.Conn
	stream io.Reader
}

func (c streamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c streamConn) Write(p []byte) (int, error) { return len(p), nil }
func (c streamConn) Close() error                { return nil }

func FuzzServerReply(f *testing.F) {
	f.Add([]byte(resultSet(2)), uint8(7))
	f.Add([]byte(packet(1, okMoreFollow)+packet(2, hugeCount)), uint8(1))
	f.Add([]byte(packet(1, "\xfd\x01\x10\x00")), uint8(255))
	f.Add([]byte(packet(1, "\xfc\x00\x00")+packet(2, hugeCount)), uint8(9))
	f.Add([]byte(packet(1, "")+packet(2, "\xfb/etc/passwd")+packet(3, "\xffno")), uint8(3))
	f.Add([]byte("\xff\xff\xff\x01\x00"), uint8(3))
	f.Add([]byte(packet(1, "\x01")+packet(2, column("v"))+"\xfe\xff\xff\x03short"), uint8(1))
	f.Fuzz(func(t *testing.T, stream []byte, step uint8) {
		conn := newQueryConn(t.Context(), streamConn{stream: bytes.NewReader(stream)}, 1<<20, func(error) {})
		if _, err := conn.Write([]byte(packet(0, "\x03SELECT 1"))); err != nil {
			t.Fatal(err)
		}
		var got []byte
		var err error
		for p := make([]byte, int(step)+1); err == nil; {
			var n int
			n, err = conn.Read(p)
			got = append(got, p[:n]...)
		}
		if !bytes.HasPrefix(stream, got) {
			t.Fatalf("%q arrived as %q", stream, got)
		}
		awaiting := true
		for rest := got; len(rest) > 0; {
			if len(rest) < 4 {
				t.Fatal("partial packet header reached the driver")
			}
			size := int(rest[0]) | int(rest[1])<<8 | int(rest[2])<<16
			if size > len(rest)-4 {
				t.Fatalf("driver saw a length of %d with only %d bytes left", size, len(rest)-4)
			}
			body := rest[4 : 4+size]
			rest = rest[4+size:]
			if !awaiting || len(body) == 0 || body[0] == 0xfb {
				continue
			}
			var count uint64
			switch wide := append(bytes.Clone(body), make([]byte, 9)...); body[0] {
			case 0xff:
			case 0xfc:
				count = uint64(binary.LittleEndian.Uint16(wide[1:]))
			case 0xfd:
				count = uint64(binary.LittleEndian.Uint32(wide[1:])) & (1<<24 - 1)
			case 0xfe:
				count = binary.LittleEndian.Uint64(wide[1:])
			default:
				count = uint64(body[0])
			}
			if count > maxColumns {
				t.Fatalf("a claim of %d columns got through", count)
			}
			awaiting = count == 0 && body[0] != 0xff
		}
	})
}

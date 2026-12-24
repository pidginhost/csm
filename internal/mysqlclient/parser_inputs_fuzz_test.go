package mysqlclient

import (
	"net"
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
		if name, got := splitHostPort(joined, fallback); name != host || got != int(port) {
			t.Fatalf("%q split into %q and %d", joined, name, got)
		}
	})
}

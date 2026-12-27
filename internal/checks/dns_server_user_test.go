package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

const dnsTestResolver = "nameserver 192.0.2.53\n"

// dnsServerRow is a connection to 198.51.100.9:53 on socket 4711.
func dnsServerRow(uid string) string {
	return "  sl  local_address rem_address\n" +
		"   0: 0A0200C0:D431 096433C6:0035 01 00000000:00000000 00:00000000 00000000 " + uid + " 0 4711 1\n"
}

// Debian and Ubuntu run BIND as "bind". A hosting account can carry any of
// these names, but never a system UID.
func TestCheckDNSConnectionsNameServerAccounts(t *testing.T) {
	for _, tc := range []struct {
		user, uid string
		want      int
	}{
		{"named", "25", 0},
		{"bind", "110", 0},
		{"bind", "1005", 1},
		{"unbound", "1006", 1},
		{"bind", "0", 1},
		{"www-data", "33", 1},
	} {
		t.Run(tc.user+tc.uid, func(t *testing.T) {
			setupDNSConnectionsFixtures(t, dnsServerRow(tc.uid), dnsTestResolver, tc.user+":x:"+tc.uid+":25::/:/usr/sbin/nologin\n")
			if got := CheckDNSConnections(context.Background(), &config.Config{}, nil); len(got) != tc.want {
				t.Errorf("findings = %+v, want %d", got, tc.want)
			}
		})
	}
}

// Whoever breaks into the name server runs other programs under its account.
func TestCheckDNSConnectionsNameServerProgram(t *testing.T) {
	for name, tc := range map[string]struct {
		exe    string
		owner  uint32
		socket string
		want   int
	}{
		"packaged BIND":          {"/usr/sbin/named", 0, "4711", 0},
		"upgraded while running": {"/usr/sbin/named (deleted)", 0, "4711", 0},
		"PowerDNS":               {"/usr/sbin/pdns_server", 0, "4711", 0},
		"interpreter":            {"/usr/bin/perl", 0, "4711", 1},
		"dropped with its name":  {"/var/cache/bind/named", 110, "4711", 1},
		"socket closed since":    {"/usr/bin/perl", 0, "4712", 0},
	} {
		t.Run(name, func(t *testing.T) {
			setupDNSConnectionsFixtures(t, dnsServerRow("110"), dnsTestResolver, "bind:x:110:25::/var/cache/bind:/usr/sbin/nologin\n")
			fixture := osFS.(*mockOS)
			readFile := fixture.readFile
			fixture.readFile = func(path string) ([]byte, error) {
				switch path {
				case "/proc/7/status":
					return []byte("Name:\tnamed\nUid:\t0\t0\t0\t0\n"), nil
				case "/proc/42/status":
					return []byte("Name:\tnamed\nUid:\t110\t110\t110\t110\n"), nil
				}
				return readFile(path)
			}
			fixture.glob = func(pattern string) ([]string, error) {
				switch pattern {
				case "/proc/[0-9]*":
					return []string{"/proc/7", "/proc/42"}, nil
				case "/proc/42/fd/*":
					return []string{"/proc/42/fd/0", "/proc/42/fd/20"}, nil
				}
				return nil, nil
			}
			fixture.readlink = func(path string) (string, error) {
				switch path {
				case "/proc/42/fd/0":
					return "/dev/null", nil
				case "/proc/42/fd/20":
					return "socket:[" + tc.socket + "]", nil
				case "/proc/42/exe":
					return tc.exe, nil
				}
				return "", os.ErrNotExist
			}
			fixture.stat = func(path string) (os.FileInfo, error) {
				if path == "/proc/42/exe" {
					return mockOwnerInfo{FileInfo: fakeFileInfo{name: filepath.Base(tc.exe)}, uid: tc.owner}, nil
				}
				return nil, os.ErrNotExist
			}
			if got := CheckDNSConnections(context.Background(), &config.Config{}, nil); len(got) != tc.want {
				t.Errorf("findings = %+v, want %d", got, tc.want)
			}
		})
	}
}

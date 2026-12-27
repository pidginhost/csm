package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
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

// dnsProc is a process of the name server's account that holds a socket.
type dnsProc struct {
	exe    string
	owner  uint32 // of the executable
	socket string
}

// withDNSServerProcesses serves a connection on socket 4711 of the account
// "bind" and these processes of it, from 42 on.
func withDNSServerProcesses(t *testing.T, procs ...dnsProc) *mockOS {
	t.Helper()
	setupDNSConnectionsFixtures(t, dnsServerRow("110"), dnsTestResolver, "bind:x:110:25::/var/cache/bind:/usr/sbin/nologin\n")
	fixture := osFS.(*mockOS)
	files := map[string]string{"/proc/7/status": "Name:\tnamed\nUid:\t0\t0\t0\t0\n"}
	links := map[string]string{}
	owners := map[string]uint32{}
	pids := []string{"7"}
	for i, p := range procs {
		dir := fmt.Sprint("/proc/", 42+i)
		pids = append(pids, filepath.Base(dir))
		files[dir+"/status"] = "Name:\tnamed\nUid:\t110\t110\t110\t110\n"
		links[dir+"/exe"], owners[dir+"/exe"] = p.exe, p.owner
		links[dir+"/fd/0"], links[dir+"/fd/20"] = "/dev/null", "socket:["+p.socket+"]"
	}
	readFile := fixture.readFile
	fixture.readFile = func(path string) ([]byte, error) {
		if data, ok := files[path]; ok {
			return []byte(data), nil
		}
		return readFile(path)
	}
	fixture.readDir = func(path string) ([]os.DirEntry, error) {
		if links[path+"/0"] != "" {
			return []os.DirEntry{dirEntry("0", false), dirEntry("20", false)}, nil
		}
		return procDir(pids...)(path)
	}
	fixture.readlink = func(path string) (string, error) {
		if target, ok := links[path]; ok {
			return target, nil
		}
		return "", os.ErrNotExist
	}
	fixture.stat = func(path string) (os.FileInfo, error) {
		if owner, ok := owners[path]; ok {
			return mockOwnerInfo{FileInfo: fakeFileInfo{name: filepath.Base(links[path])}, uid: owner}, nil
		}
		return nil, os.ErrNotExist
	}
	return fixture
}

// Whoever breaks into the name server runs other programs under its account.
func TestCheckDNSConnectionsNameServerProgram(t *testing.T) {
	named, perl := dnsProc{"/usr/sbin/named", 0, "4711"}, dnsProc{"/usr/bin/perl", 0, "4711"}
	for name, tc := range map[string]struct {
		procs []dnsProc
		want  int
	}{
		"packaged BIND":            {[]dnsProc{named}, 0},
		"upgraded while running":   {[]dnsProc{{"/usr/sbin/named (deleted)", 0, "4711"}}, 0},
		"PowerDNS":                 {[]dnsProc{{"/usr/sbin/pdns_server", 0, "4711"}}, 0},
		"PowerDNS Recursor":        {[]dnsProc{{"/usr/sbin/pdns_recursor", 0, "4711"}}, 0},
		"Knot Resolver":            {[]dnsProc{{"/usr/sbin/kresd", 0, "4711"}}, 0},
		"BIND with PKCS #11":       {[]dnsProc{{"/usr/sbin/named-pkcs11", 0, "4711"}}, 0},
		"interpreter":              {[]dnsProc{perl}, 1},
		"dropped with its name":    {[]dnsProc{{"/var/cache/bind/named", 110, "4711"}}, 1},
		"socket closed since":      {[]dnsProc{{"/usr/bin/perl", 0, "4712"}}, 0},
		"shared with the server":   {[]dnsProc{named, perl}, 1},
		"shared by two others":     {[]dnsProc{perl, named, perl}, 1},
		"two server processes":     {[]dnsProc{named, named}, 0},
		"other program without it": {[]dnsProc{named, {"/usr/bin/perl", 0, "4712"}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			withDNSServerProcesses(t, tc.procs...)
			ctx, incomplete := withIncompleteCheckCollector(context.Background())
			if got := CheckDNSConnections(ctx, &config.Config{}, nil); len(got) != tc.want {
				t.Errorf("findings = %+v, want %d", got, tc.want)
			}
			if incomplete.contains("dns_connections") {
				t.Error("incomplete")
			}
		})
	}
}

// Without the list of who holds the sockets, earlier findings must stay.
func TestCheckDNSConnectionsIncompleteWithoutHolders(t *testing.T) {
	for name, fail := range map[string]func(path string, cancel func()) error{
		"process table": func(path string, _ func()) error {
			if path == "/proc" {
				return syscall.EIO
			}
			return nil
		},
		"open files": func(path string, _ func()) error {
			if path == "/proc/42/fd" {
				return syscall.EACCES
			}
			return nil
		},
		"cancelled": func(_ string, cancel func()) error { cancel(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := withDNSServerProcesses(t, dnsProc{"/usr/bin/perl", 0, "4711"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			readDir := fixture.readDir
			fixture.readDir = func(path string) ([]os.DirEntry, error) {
				if err := fail(path, cancel); err != nil {
					return nil, err
				}
				return readDir(path)
			}
			ctx, incomplete := withIncompleteCheckCollector(ctx)
			if got := CheckDNSConnections(ctx, &config.Config{}, nil); len(got) != 0 {
				t.Errorf("findings = %+v", got)
			}
			if !incomplete.contains("dns_connections") {
				t.Error("not marked incomplete")
			}
		})
	}
}

// Some distributions run the resolver under an account of its own.
func TestResolverPackageAccountsAreServers(t *testing.T) {
	withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) {
		return []byte("pdns-recursor:x:110:110::/:/sbin/nologin\nknot-resolver:x:111:111::/:/sbin/nologin\npdns-recursor:x:1001:1001::/home/a:/bin/sh\n"), nil
	}})
	if got := resolveDNSServerUIDs(); len(got) != 2 || !got["110"] || !got["111"] {
		t.Errorf("UIDs = %v, want the two system accounts", got)
	}
}

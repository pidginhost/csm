package mysqlclient

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// MySQL admits a user over the socket by the identity of the process that
// connects. A site's login must never arrive there as root.
func TestSiteLoginsDoNotReachTheSocketAsRoot(t *testing.T) {
	dir, err := os.MkdirTemp("", "csm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err = os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the unprivileged user must reach the socket.
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err = os.Chmod(socket, 0o777); err != nil { // #nosec G302 -- as MySQL creates it.
		t.Fatal(err)
	}
	root, err := loadRootCredsFrom(t, "[client]\nuser=root\nsocket="+socket+"\n")
	if err != nil {
		t.Fatal(err)
	}
	site := uint32(os.Geteuid()) // #nosec G115 -- a user ID.
	if site == 0 {
		site = nobodyUID
	}
	for name, tc := range map[string]struct {
		creds Creds
		want  uint32
	}{
		"site":          {Creds{User: "root", Password: "x", Host: "localhost:" + socket}, site},
		"administrator": {root, uint32(os.Geteuid())}, // #nosec G115 -- a user ID.
	} {
		peer := make(chan uint32, 1)
		go func() {
			defer close(peer)
			conn, acceptErr := listener.AcceptUnix()
			if acceptErr != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			raw, _ := conn.SyscallConn()
			_ = raw.Control(func(fd uintptr) {
				if cred, credErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); credErr == nil {
					peer <- cred.Uid
				}
			})
		}()
		_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, _ = PerAccountQuery(ctx, tc.creds, "SELECT 1")
		cancel()
		if got, ok := <-peer; !ok || got != tc.want {
			t.Errorf("%s: the server saw user %d (connected %v), want %d", name, got, ok, tc.want)
		}
	}
	// No thread keeps the other identity.
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		var st unix.Stat_t
		if unix.Stat("/proc/self/task/"+task.Name()+"/stat", &st) == nil && os.Geteuid() == 0 && st.Uid != 0 {
			t.Errorf("thread %s runs as user %d", task.Name(), st.Uid)
		}
	}
}

func loadRootCredsFrom(t *testing.T, body string) (Creds, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "my.cnf")
	writeRootCnf(t, path, body)
	SetRootCnfPath(path)
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	return loadRootCreds()
}

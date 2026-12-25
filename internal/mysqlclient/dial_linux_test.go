package mysqlclient

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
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

// A database in a container runs as a user this host does not know. Its
// socket is safe where only that user can create one.
func TestAdministratorReachesServerOfAnyUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to run a server as another user")
	}
	const serverUID = 54321
	for _, tc := range []struct {
		mode      os.FileMode
		owner     int
		reachable bool
	}{
		{0o755, serverUID, true},
		{0o777 | os.ModeSticky, serverUID, false},
		// The path passes the ownership check. Only the peer identifies
		// the listener in this case.
		{0o777 | os.ModeSticky, 0, false},
	} {
		dir := t.TempDir()
		if err := errors.Join(os.Chown(dir, serverUID, serverUID), os.Chmod(dir, tc.mode)); err != nil { // #nosec G302 -- the directories under test.
			t.Fatal(err)
		}
		socket := filepath.Join(dir, "s")
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err = unix.Bind(fd, &unix.SockaddrUnix{Name: socket}); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(socket, tc.owner, tc.owner); err != nil {
			t.Fatal(err)
		}
		// The kernel records the user of the thread that listens.
		listening := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, ^uintptr(0), serverUID, ^uintptr(0)); errno != 0 {
				listening <- errno
				return
			}
			listening <- unix.Listen(fd, 1)
		}()
		if err = <-listening; err != nil {
			t.Fatal(err)
		}
		conn, err := Creds{User: "root", admin: true}.dial(t.Context(), "unix", socket)
		if (err == nil) != tc.reachable || (err != nil && !errors.Is(err, errUntrustedSocket)) {
			t.Errorf("directory mode %v, socket owner %d: %v, want reachable=%v", tc.mode, tc.owner, err, tc.reachable)
		}
		if err == nil {
			_ = conn.Close()
		}
	}
}

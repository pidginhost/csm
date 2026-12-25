package mysqlclient

import (
	"context"
	"net"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// nobodyUID is the kernel's overflow user. No database user belongs to it.
const nobodyUID = 65534

// dialSocketAsSite connects with the rights of an unprivileged local user.
// MySQL can admit a user by the identity of the connecting process, whatever
// the password is. CSM runs as root, so a site that names the database user
// "root" would get in as the administrator.
func dialSocketAsSite(ctx context.Context, path string) (net.Conn, error) {
	if os.Geteuid() != 0 {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- a descriptor the kernel returned.
	defer func() { _ = file.Close() }()
	// A goroutine of its own, so that ending it can discard its thread.
	var connect sync.WaitGroup
	connect.Go(func() { err = connectAsNobody(fd, path) })
	connect.Wait()
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "unix", Addr: &net.UnixAddr{Name: path, Net: "unix"}, Err: err}
	}
	return net.FileConn(file)
}

// connectAsNobody changes the user of its own thread only, which the raw
// system call does and syscall.Setresuid does not. The kernel records the
// identity for the server during connect, and that does not block on a
// non-blocking local socket. The real and saved users stay root, so nobody
// cannot signal the thread. If the user cannot be restored, the goroutine ends
// locked and the runtime discards the thread.
func connectAsNobody(fd int, path string) error {
	const keep = ^uintptr(0)
	runtime.LockOSThread()
	if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, keep, nobodyUID, keep); errno != 0 {
		runtime.UnlockOSThread()
		return os.NewSyscallError("setresuid", errno)
	}
	err := os.NewSyscallError("connect", unix.Connect(fd, &unix.SockaddrUnix{Name: path}))
	if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, keep, 0, keep); errno == 0 {
		runtime.UnlockOSThread()
	}
	return err
}

// Check the listener itself before the driver can send login data. Checking
// the path alone misses replaced sockets and the targets of symlinks.
func trustedSocketPeer(conn net.Conn) bool {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peerErr == nil && (int64(peer.Uid) == int64(os.Geteuid()) || databaseSocketOwner(peer.Uid))
}

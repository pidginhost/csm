package systemdrun

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// Socket returns the parent's connection and the child's end of a new Unix
// stream pair, for the stdio of a worker that talks to its parent while it
// runs. The caller closes the child's end once the child has it.
func Socket() (*net.UnixConn, *os.File, error) {
	pair, err := Socketpair()
	if err != nil {
		return nil, nil, fmt.Errorf("systemdrun: socketpair: %w", err)
	}
	parentFile := os.NewFile(uintptr(pair[0]), "unit-parent")
	childFile := os.NewFile(uintptr(pair[1]), "unit-child")
	c, err := net.FileConn(parentFile)
	_ = parentFile.Close()
	if err != nil {
		_ = childFile.Close()
		return nil, nil, fmt.Errorf("systemdrun: unit socket: %w", err)
	}
	return c.(*net.UnixConn), childFile, nil
}

// Socketpair returns a close-on-exec Unix stream pair. Holding ForkLock keeps
// a concurrent exec from inheriting the descriptors before they are marked;
// SOCK_CLOEXEC would do this atomically, but it does not exist on every
// platform the packages are built on.
func Socketpair() ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return [2]int{}, err
	}
	syscall.CloseOnExec(pair[0])
	syscall.CloseOnExec(pair[1])
	return pair, nil
}

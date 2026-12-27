package checks

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/netutil"
)

// remoteShellMessage starts the finding for a shell controlled over the
// network. Automatic termination looks for that evidence again.
const remoteShellMessage = "Shell controlled over the network"

// remoteShells finds shells that take their commands from the network. A
// command line can only hint at one: the evidence is the connection a shell
// reads from, so it names a process that is safe to stop.
type remoteShells struct {
	ctx context.Context
	// peers caches, per network namespace, the remote end of each connected
	// socket by inode.
	peers map[string]map[string]string
}

// peer returns the remote address that controls pid, or "" when pid is not a
// shell reading commands from a network connection. Three shapes count: the
// connection is the shell's input, the shell's parent relays it, or an
// interactive shell exchanges data over pipes with a connected process.
func (r *remoteShells) peer(pid, exe string, cmdline []byte) string {
	// A single NUL is a complete argv with an empty program name.
	if !isShellCommand(exe, cmdline) || len(cmdline) == 0 || cmdline[len(cmdline)-1] != 0 {
		return ""
	}
	readsInput, interactive, _ := shellInvocation(shellArguments(exe, cmdline))
	if !readsInput {
		return ""
	}
	stdin := filepath.Join("/proc", pid, "fd", "0")
	input, err := osFS.Readlink(stdin)
	if err != nil {
		if procReadFailed(err) {
			markCheckIncomplete(r.ctx, "suspicious_processes")
		}
		return ""
	}
	peer := r.socketPeer(pid, input)
	if peer != "" {
		// A terminal shell can redirect stdin for the duration of a read
		// builtin. Require a return channel before stopping that session.
		_, tty, ok := procParentAndTTY(pid)
		if !ok {
			markCheckIncomplete(r.ctx, "suspicious_processes")
			return ""
		}
		if tty != 0 {
			out, outErr := osFS.Readlink(filepath.Join("/proc", pid, "fd", "1"))
			diagnostics, diagErr := osFS.Readlink(filepath.Join("/proc", pid, "fd", "2"))
			if out != input && diagnostics != input {
				if procReadFailed(outErr) || procReadFailed(diagErr) {
					markCheckIncomplete(r.ctx, "suspicious_processes")
				}
				return ""
			}
		}
	} else {
		peer = r.relayingParent(pid, input)
	}
	if peer == "" && interactive {
		peer = r.pipeReader(pid)
	}
	// Reading the network and process tables can take long enough for a
	// shell to return to its terminal.
	if peer != "" {
		if current, err := osFS.Readlink(stdin); err == nil && current == input {
			return peer
		}
	}
	return ""
}

func (r *remoteShells) socketPeer(pid, target string) string {
	inode, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return ""
	}
	return r.sockets(pid)[strings.TrimSuffix(inode, "]")]
}

// EL8 installs the general-purpose interpreter under libexec. Other service
// binaries can share its prefix, and panel directories can contain a copy.
var platformPython = regexp.MustCompile(`^/usr/libexec/platform-python(?:[0-9]+(?:\.[0-9]+)?m?)?$`)

// relayingParent covers a shell on a terminal or pipe its parent made: a
// script that moved its own input and output to the connection before it
// started the shell, or a network tool told to run one. A shell that reads a
// file or another program instead is doing its own work.
func (r *remoteShells) relayingParent(pid, input string) string {
	ppid, tty, ok := procParentAndTTY(pid)
	if !ok || ppid <= 1 {
		return ""
	}
	parent := strconv.Itoa(ppid)
	exe := getProcessExe(parent)
	uid := getProcessUID(pid)
	if exe == "" || uid == "" || getProcessUID(parent) != uid {
		return ""
	}
	if isControlPlaneExe(exe) && !platformPython.MatchString(strings.TrimSuffix(exe, " (deleted)")) {
		return ""
	}
	terminal := strings.HasPrefix(input, "/dev/pts/")
	if isNetworkRelay(exe) {
		if terminal || strings.HasPrefix(input, "pipe:[") || strings.HasPrefix(input, "socket:[") {
			return r.anySocket(parent)
		}
		return ""
	}
	if !terminal {
		return ""
	}
	socket := r.parentSocket(parent)
	peer := r.socketPeer(parent, socket)
	if peer == "" {
		return ""
	}
	// The shell's own input stays on the terminal even if its parent
	// disconnects or exits while we read the network tables.
	current, currentTTY, ok := procParentAndTTY(pid)
	if !ok || current != ppid || currentTTY != tty || getProcessExe(parent) != exe ||
		getProcessUID(parent) != uid || r.parentSocket(parent) != socket {
		return ""
	}
	// A child on the parent's own controlling terminal can be taking
	// commands directly from the user who started the parent.
	if tty != 0 {
		_, parentTTY, ok := procParentAndTTY(parent)
		if !ok {
			markCheckIncomplete(r.ctx, "suspicious_processes")
			return ""
		}
		if parentTTY == tty {
			return ""
		}
	}
	return peer
}

func (r *remoteShells) parentSocket(parent string) string {
	in, inErr := osFS.Readlink(filepath.Join("/proc", parent, "fd", "0"))
	out, outErr := osFS.Readlink(filepath.Join("/proc", parent, "fd", "1"))
	if procReadFailed(inErr) || procReadFailed(outErr) {
		markCheckIncomplete(r.ctx, "suspicious_processes")
	}
	if inErr != nil || outErr != nil || in != out {
		return ""
	}
	return in
}

// A one-way pipeline can just be a terminal sending output to a log
// server. Require a return pipe to the shell, directly or through one
// forwarding process (for example, cat reading a FIFO).
func (r *remoteShells) pipeReader(pid string) string {
	input, output := pipeFD(pid, "0"), pipeFD(pid, "1")
	if input == nil || output == nil || os.SameFile(input, output) {
		return ""
	}
	uid := getProcessUID(pid)
	if uid == "" {
		return ""
	}
	type reader struct {
		id     string
		output os.FileInfo
	}
	var readers []reader
	returns := []os.FileInfo{input}
	for _, id := range processIDs(r.ctx, "suspicious_processes") {
		if r.ctx.Err() != nil {
			return ""
		}
		if id == pid {
			continue
		}
		out := pipeFD(id, "1")
		if out == nil {
			continue
		}
		in := pipeFD(id, "0")
		readsOutput := in != nil && os.SameFile(in, output)
		if (!readsOutput && !os.SameFile(out, input)) || getProcessUID(id) != uid {
			continue
		}
		if readsOutput {
			readers = append(readers, reader{id, out})
			continue
		}
		// The forwarder may open the FIFO itself instead of inheriting
		// it as standard input.
		fds, err := osFS.ReadDir(filepath.Join("/proc", id, "fd"))
		if procReadFailed(err) {
			markCheckIncomplete(r.ctx, "suspicious_processes")
		}
		for _, fd := range fds {
			if fd.Name() == "1" || fd.Name() == "2" {
				continue
			}
			if pipe := pipeFD(id, fd.Name()); pipe != nil {
				returns = append(returns, pipe)
			}
		}
	}
	for _, rd := range readers {
		for _, path := range returns {
			if os.SameFile(rd.output, path) {
				if peer := r.anySocket(rd.id); peer != "" {
					return peer
				}
				break
			}
		}
	}
	return ""
}

// A FIFO can be replaced while still open or share a pathname across
// mount namespaces. Compare the open objects, not their displayed paths.
func pipeFD(pid, fd string) os.FileInfo {
	info, err := osFS.Stat(filepath.Join("/proc", pid, "fd", fd))
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return nil
	}
	return info
}

func (r *remoteShells) anySocket(pid string) string {
	peers := r.sockets(pid)
	for _, inode := range heldSockets(r.ctx, "suspicious_processes", pid, peers) {
		return peers[inode]
	}
	return ""
}

func (r *remoteShells) sockets(pid string) map[string]string {
	ns, err := osFS.Readlink(filepath.Join("/proc", pid, "ns", "net"))
	if peers, ok := r.peers[ns]; ok && err == nil {
		return peers
	}
	peers := make(map[string]string)
	// Linux can move an accepted IPv4 socket from tcp6 to tcp with
	// IPV6_ADDRFORM. Only consult socket diagnostics for ambiguous binds.
	only6 := sync.OnceValue(func() map[string]bool {
		self, readErr := osFS.Readlink("/proc/self/ns/net")
		if err != nil || readErr != nil || ns != self {
			return nil
		}
		return readIPv6OnlyListeners()
	})
	for _, protocol := range []string{"tcp", "udp"} {
		var rows []string
		for _, name := range []string{protocol, protocol + "6"} {
			data, readErr := osFS.ReadFile(filepath.Join("/proc", pid, "net", name))
			if readErr != nil {
				// A host without IPv6 has no second table.
				if name != protocol && os.IsNotExist(readErr) {
					continue
				}
				// A missing table might hide a root listener. Never cache
				// a partial snapshot for the rest of the namespace.
				if procReadFailed(readErr) {
					markCheckIncomplete(r.ctx, "suspicious_processes")
				}
				return nil
			}
			rows = append(rows, strings.Split(string(data), "\n")...)
		}
		maps.Copy(peers, connectedPeers(rows, func(inode string) bool { return only6()[inode] }))
	}
	if err == nil {
		if r.peers == nil {
			r.peers = make(map[string]map[string]string)
		}
		r.peers[ns] = peers
	}
	return peers
}

// connectedPeers maps the inode of each connected socket in the rows of
// /proc/net/tcp and its siblings to its remote address. It leaves out
// loopback peers and connections a root listener accepted: a service root
// configured, such as an inetd or a panel terminal, hands those to a shell.
func connectedPeers(rows []string, only6 func(string) bool) map[string]string {
	type listener struct {
		addr  netip.Addr
		inode string
	}
	type connection struct {
		inode       string
		local, peer netip.AddrPort
	}
	var connections []connection
	rootListeners := make(map[uint16][]listener)
	for _, row := range rows {
		f := strings.Fields(row)
		// sl, local, remote, state, queues, timer, retransmits, uid, timeout, inode.
		if len(f) < 10 || (f[3] != "01" && f[3] != "0A") {
			continue
		}
		local, err := netutil.ParseProcSocketAddress(f[1])
		if err != nil {
			continue
		}
		if f[3] == "0A" {
			if f[7] == "0" {
				rootListeners[local.Port()] = append(rootListeners[local.Port()], listener{local.Addr(), f[9]})
			}
			continue
		}
		peer, err := netutil.ParseProcSocketAddress(f[2])
		if err != nil || peer.Addr().IsLoopback() || peer.Addr().IsUnspecified() || f[9] == "0" {
			continue
		}
		connections = append(connections, connection{f[9], local, peer})
	}
	peers := make(map[string]string)
next:
	for _, c := range connections {
		local := c.local.Addr()
		for _, l := range rootListeners[c.local.Port()] {
			if l.addr == local {
				continue next
			}
			if !l.addr.IsUnspecified() {
				continue
			}
			// A mapped wildcard covers IPv4 alone. An IPv6 wildcard
			// can take both families unless the kernel says otherwise.
			if l.addr.Is4() == local.Is4() || (l.addr.Is6() && !only6(l.inode)) {
				continue next
			}
		}
		peers[c.inode] = c.peer.String()
	}
	return peers
}

// shellArguments returns the arguments after the shell's own name.
func shellArguments(exe string, cmdline []byte) []string {
	if filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == "busybox" {
		_, rest, _ := busyboxApplet(cmdline)
		return splitArgv([]byte(rest))
	}
	if argv := splitArgv(cmdline); len(argv) > 1 {
		return argv[1:]
	}
	return nil
}

// isNetworkRelay matches the tools that connect a program to a socket.
func isNetworkRelay(exe string) bool {
	family := javaToolFamily[filepath.Base(strings.TrimSuffix(exe, " (deleted)"))]
	return family == "nc" || family == "socat"
}

// netcatExec matches netcat told to run a program. The name must stand alone:
// "rsync -e ssh" ends in the same letters.
var netcatExec = regexp.MustCompile(`(?:^|[^\w.-])((?:nc|ncat|netcat|nc\.traditional)) ((?:-\S+ )*)-([a-zA-Z]*)e\b`)

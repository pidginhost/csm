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
// interactive shell writes to a pipe whose reader holds one.
func (r *remoteShells) peer(pid, exe string, cmdline []byte) string {
	if !isShellCommand(exe, cmdline) {
		return ""
	}
	readsInput, interactive, _ := shellInvocation(shellArguments(exe, cmdline))
	if !readsInput {
		return ""
	}
	if peer := r.descriptor(pid, "0"); peer != "" {
		return peer
	}
	if peer := r.relayingParent(pid); peer != "" {
		return peer
	}
	if !interactive {
		return ""
	}
	return r.pipeReader(pid)
}

// descriptor returns the remote end of the connected socket pid has open as fd.
func (r *remoteShells) descriptor(pid, fd string) string {
	target, _ := osFS.Readlink(filepath.Join("/proc", pid, "fd", fd))
	inode, ok := strings.CutPrefix(target, "socket:[")
	if !ok {
		return ""
	}
	return r.sockets(pid)[strings.TrimSuffix(inode, "]")]
}

// relayingParent covers a shell on a terminal or pipe its parent made: a
// script that moved its own input and output to the connection before it
// started the shell, or a network tool told to run one. A shell that reads a
// file or another program instead is doing its own work.
func (r *remoteShells) relayingParent(pid string) string {
	ppid, _, ok := procParentAndTTY(pid)
	if !ok || ppid <= 1 {
		return ""
	}
	parent := strconv.Itoa(ppid)
	exe := getProcessExe(parent)
	uid := getProcessUID(pid)
	if exe == "" || uid == "" || getProcessUID(parent) != uid || isControlPlaneExe(exe) {
		return ""
	}
	input, _ := osFS.Readlink(filepath.Join("/proc", pid, "fd", "0"))
	terminal := strings.HasPrefix(input, "/dev/pts/")
	if isNetworkRelay(exe) {
		if terminal || strings.HasPrefix(input, "pipe:[") || strings.HasPrefix(input, "socket:[") {
			return r.anySocket(parent)
		}
		return ""
	}
	in, _ := osFS.Readlink(filepath.Join("/proc", parent, "fd", "0"))
	out, _ := osFS.Readlink(filepath.Join("/proc", parent, "fd", "1"))
	if !terminal || in != out {
		return ""
	}
	return r.descriptor(parent, "0")
}

// pipeReader covers `sh -i <fifo | nc host port >fifo` and its mirror image:
// the shell's output is the input of a process of the same account that holds
// a network connection.
func (r *remoteShells) pipeReader(pid string) string {
	output := filepath.Join("/proc", pid, "fd", "1")
	pipe, _ := osFS.Readlink(output)
	uid := getProcessUID(pid)
	if pipe == "" || uid == "" {
		return ""
	}
	if !strings.HasPrefix(pipe, "pipe:[") {
		// A named pipe shows its path. Two programs can share a terminal or
		// /dev/null without passing anything on.
		if info, err := osFS.Stat(output); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			return ""
		}
	}
	for _, id := range processIDs(r.ctx, "suspicious_processes") {
		if id == pid {
			continue
		}
		if input, _ := osFS.Readlink(filepath.Join("/proc", id, "fd", "0")); input != pipe || getProcessUID(id) != uid {
			continue
		}
		if peer := r.anySocket(id); peer != "" {
			return peer
		}
	}
	return ""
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
	// A TCP listener says nothing about a UDP socket on the same port number.
	for _, protocol := range []string{"tcp", "udp"} {
		var rows []string
		for _, name := range []string{protocol, protocol + "6"} {
			// A host without IPv6 has no second table.
			data, _ := osFS.ReadFile(filepath.Join("/proc", pid, "net", name))
			rows = append(rows, strings.Split(string(data), "\n")...)
		}
		maps.Copy(peers, connectedPeers(rows))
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
func connectedPeers(rows []string) map[string]string {
	type connection struct {
		inode       string
		local, peer netip.AddrPort
	}
	var connections []connection
	rootListeners := make(map[uint16][]netip.Addr)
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
				rootListeners[local.Port()] = append(rootListeners[local.Port()], local.Addr())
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
		for _, addr := range rootListeners[c.local.Port()] {
			if addr.IsUnspecified() || addr == c.local.Addr() {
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
var netcatExec = regexp.MustCompile(`(?i)(?:^|[^\w.-])(?:nc|ncat|netcat|nc\.traditional) (?:-\S+ )*-\w*e\b`)

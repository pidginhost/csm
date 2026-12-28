package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// DetachedWebProcessCheck reports a process holding a PHP listener without a
// live web worker in its ancestry. Legitimate background jobs also do this,
// so only a shell, the loop shape a webshell leaves behind, is Critical and
// may be stopped; anything else is a Warning to review.
const DetachedWebProcessCheck = "detached_web_process"

// detachedWebProcessMinAge keeps short jobs a request starts in the
// background, such as an image conversion, out of the report.
const detachedWebProcessMinAge = 5 * time.Minute

// detachedWebProcessOwner is the check's name in the runner.
const detachedWebProcessOwner = "detached_processes"

type webSocketHolder struct {
	pid     int
	exe     string
	uid     string
	start   uint64
	sockets []string
	program programObservation
}

// CheckDetachedWebProcesses reports non-root processes that hold a PHP
// handler's listening socket without a web runtime in their ancestry.
func CheckDetachedWebProcesses(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	listeners, err := unixListeners()
	if err != nil {
		markCheckIncomplete(ctx, detachedWebProcessOwner)
	}
	if len(listeners) == 0 || ctx.Err() != nil {
		return nil
	}
	// Without the uptime no process can be shown to be old enough.
	if _, ok := procUptime(); !ok {
		markCheckIncomplete(ctx, detachedWebProcessOwner)
	}
	heldByPHP := make(map[string]bool)
	var holders []webSocketHolder
	now := time.Now()
	for _, id := range processIDs(ctx, detachedWebProcessOwner) {
		if ctx.Err() != nil {
			return nil
		}
		pid, ok := parseProcessPID(id)
		if !ok {
			continue
		}
		start, ok := procStartTicks(id)
		if !ok {
			markLiveProcessUnread(ctx, detachedWebProcessOwner, id)
			continue
		}
		// A kernel thread has no executable link, which reads as absent.
		exe, exeErr := detachedProcessExe(id)
		if procReadFailed(exeErr) {
			markCheckIncomplete(ctx, detachedWebProcessOwner)
		}
		php := isServerPHPExe(exe)
		uid := getProcessUID(id)
		if uid == "" {
			markLiveProcessUnread(ctx, detachedWebProcessOwner, id)
		}
		// Descriptor tables can be large. Only PHP workers and eligible detached
		// processes can contribute evidence, so reject other processes first.
		if !php && (exe == "" || uid == "" || uid == "0" || isWebServerExe(exe) ||
			!processStartedBefore(id, now.Add(-detachedWebProcessMinAge))) {
			continue
		}
		if !php {
			if _, ok := detachedWebParent(id); !ok {
				continue
			}
		}
		program := observeProgram(pid)
		held := heldSockets(ctx, detachedWebProcessOwner, id, listeners)
		if len(held) == 0 {
			continue
		}
		h := webSocketHolder{pid: pid, exe: exe, uid: uid, start: start, sockets: held, program: program}
		if !h.current() {
			continue
		}
		if php {
			for _, inode := range held {
				heldByPHP[inode] = true
			}
			continue
		}
		holders = append(holders, h)
	}

	var findings []alert.Finding
	for _, h := range holders {
		if ctx.Err() != nil {
			return nil
		}
		var sockets []string
		for _, inode := range h.sockets {
			if heldByPHP[inode] || phpHandlerSocketPath(listeners[inode]) {
				sockets = append(sockets, listeners[inode])
			}
		}
		if len(sockets) == 0 {
			continue
		}
		id := strconv.Itoa(h.pid)
		parent, ok := detachedWebParent(id)
		if !ok {
			continue
		}
		cmdline, _ := readProcessFile(ctx, detachedWebProcessOwner, id, "cmdline")
		// A scan spans many processes. Do not attach an old process's socket
		// evidence to a replacement PID, executable or account.
		if !h.current() {
			continue
		}
		f := alert.Finding{
			Severity:  alert.Warning,
			Check:     DetachedWebProcessCheck,
			Message:   fmt.Sprintf("Detached process holds a PHP handler socket: %s (PID %d)", h.exe, h.pid),
			Details:   fmt.Sprintf("PID: %d, UID: %s, parent PID: %d, exe: %s, cmdline: %s\nHolds PHP handler socket: %s\nSocket inheritance also occurs in legitimate background jobs; review before taking action.", h.pid, h.uid, parent, h.exe, redactProcCommandLine(cmdline), strings.Join(sockets, ", ")),
			PID:       h.pid,
			Program:   h.program.linkedProgram(h.exe),
			TenantID:  HostingAccountForUser(uidStringToUser(h.uid)),
			Timestamp: now,
		}
		if isShellCommand(h.exe, cmdline) {
			f.Severity = alert.Critical
			f.Message = fmt.Sprintf("Shell left running by a web request: %s (PID %d)", h.exe, h.pid)
			f.Details = fmt.Sprintf("PID: %d, UID: %s, parent PID: %d, exe: %s, cmdline: %s\nHolds PHP handler socket: %s", h.pid, h.uid, parent, h.exe, redactProcCommandLine(cmdline), strings.Join(sockets, ", "))
			// The rules for a process that writes back a removed file decide
			// what may be stopped: nil with a terminal or an SSH, cron or
			// cPanel session in the ancestry.
			for _, pid := range restoreWriterChain(h.pid, now, detachedShell) {
				id := strconv.Itoa(pid)
				if isShellProcess(id, getProcessExe(id)) {
					f.WriterChain = append(f.WriterChain, pid)
				}
			}
			f.WriterObservedAt = now
		}
		findings = append(findings, f)
	}
	return dropCoveredDetachedProcesses(findings)
}

// markLiveProcessUnread is for a helper that says only that it could not judge
// a process: one that is still listed was not read, one that is gone was.
func markLiveProcessUnread(ctx context.Context, owner, pid string) {
	if _, err := osFS.Stat(filepath.Join("/proc", pid)); !os.IsNotExist(err) {
		markCheckIncomplete(ctx, owner)
	}
}

// procfs resolves executable symlinks. argv[0] is only used for BusyBox,
// whose executable is shared by shells and non-shell applets.
func isShellCommand(exe string, cmdline []byte) bool {
	switch filepath.Base(strings.TrimSuffix(exe, " (deleted)")) {
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh":
		return true
	case "busybox":
		applet, _, ok := busyboxApplet(cmdline)
		return ok && isBusyboxShellApplet(applet)
	}
	return false
}

// busyboxApplet returns the applet a BusyBox command line runs, argv[0] or
// the first argument after leading busybox names, and the NUL-separated
// arguments after it.
func busyboxApplet(cmdline []byte) (applet, rest string, ok bool) {
	arg0, rest, ok := strings.Cut(string(cmdline), "\x00")
	if !ok {
		return "", "", false
	}
	applet = filepath.Base(strings.TrimPrefix(arg0, "-"))
	for strings.HasPrefix(applet, "busybox") {
		applet, rest, ok = strings.Cut(rest, "\x00")
		if !ok {
			return "", "", false
		}
		applet = filepath.Base(applet)
	}
	return applet, rest, true
}

func isBusyboxShellApplet(applet string) bool {
	return applet == "sh" || applet == "ash" || applet == "hush" || applet == "bash"
}

func isShellProcess(pid, exe string) bool {
	cmdline, _ := osFS.ReadFile(filepath.Join("/proc", pid, "cmdline"))
	return isShellCommand(exe, cmdline) && getProcessExe(pid) == exe
}

// dropCoveredDetachedProcesses keeps one finding per process tree: a process
// already in another finding's stop chain is stopped with it.
func dropCoveredDetachedProcesses(findings []alert.Finding) []alert.Finding {
	covered := make(map[int]bool)
	for _, f := range findings {
		for _, pid := range f.WriterChain {
			if pid != f.PID {
				covered[pid] = true
			}
		}
	}
	out := findings[:0]
	for _, f := range findings {
		if !covered[f.PID] {
			out = append(out, f)
		}
	}
	return out
}

// detachedProcessExe names a program whose path the kernel cannot print, so an
// account cannot hide one, or hold back the check, with a deep directory.
func detachedProcessExe(id string) (string, error) {
	exe, err := osFS.Readlink(filepath.Join("/proc", id, "exe"))
	if errors.Is(err, syscall.ENAMETOOLONG) {
		return "(path too long to read)", nil
	}
	return exe, err
}

func (h webSocketHolder) current() bool {
	id := strconv.Itoa(h.pid)
	exe, _ := detachedProcessExe(id)
	uid := getProcessUID(id)
	start, ok := procStartTicks(id)
	return ok && start == h.start && exe == h.exe && uid == h.uid
}

// detachedWebParent requires a complete ancestry to init with no live web
// runtime. Checking only the immediate parent mistakes a request's shell
// grandchildren for detached jobs. Procfs exposes parents in its own PID
// namespace; missing ancestors or namespace boundaries are inconclusive.
func detachedWebParent(id string) (int, bool) {
	parent, _, ok := procParentAndTTY(id)
	if !ok {
		return 0, false
	}
	for p, depth := parent, 0; depth < maxRestoreChainDepth; depth++ {
		if p == 1 {
			return parent, true
		}
		if p < 1 {
			return 0, false
		}
		ancestor := strconv.Itoa(p)
		exe, _ := detachedProcessExe(ancestor)
		if exe == "" || isWebServerExe(exe) {
			return 0, false
		}
		p, _, ok = procParentAndTTY(ancestor)
		if !ok {
			return 0, false
		}
	}
	return 0, false
}

// unixListeners maps the inode of each listening unix socket to its path.
func unixListeners() (map[string]string, error) {
	data, err := osFS.ReadFile("/proc/net/unix")
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		inode, path, ok := parseUnixListener(line)
		if ok {
			out[inode] = path
		}
	}
	return out, nil
}

func parseUnixListener(line string) (inode, path string, ok bool) {
	// Only the seven fixed columns are whitespace-delimited. Everything after
	// the inode's separator is the socket name, including spaces and tabs.
	var fields [7]string
	for i := range fields {
		line = strings.TrimLeft(line, " \t")
		end := strings.IndexAny(line, " \t")
		if end < 0 {
			return "", "", false
		}
		fields[i], line = line[:end], line[end+1:]
	}
	flags, err := strconv.ParseUint(fields[3], 16, 32)
	if err != nil || flags&0x10000 == 0 || fields[4] != "0001" || line == "" {
		return "", "", false
	}
	number, err := strconv.ParseUint(fields[6], 10, 64)
	if err != nil || number == 0 {
		return "", "", false
	}
	return fields[6], line, true
}

// heldSockets returns the inodes of the given sockets that the process holds
// open.
func heldSockets[V any](ctx context.Context, owner, pid string, sockets map[string]V) []string {
	dir := filepath.Join("/proc", pid, "fd")
	fds, err := osFS.ReadDir(dir)
	if procReadFailed(err) {
		markCheckIncomplete(ctx, owner)
	}
	var held []string
	seen := make(map[string]bool)
	for _, fd := range fds {
		if ctx.Err() != nil {
			return nil
		}
		target, err := osFS.Readlink(filepath.Join(dir, fd.Name()))
		if err != nil {
			// A socket name is short, so a path too long to print is no socket.
			if procReadFailed(err) && !errors.Is(err, syscall.ENAMETOOLONG) {
				markCheckIncomplete(ctx, owner)
			}
			continue
		}
		inode, ok := strings.CutPrefix(target, "socket:[")
		if !ok {
			continue
		}
		inode, ok = strings.CutSuffix(inode, "]")
		if !ok {
			continue
		}
		if _, listed := sockets[inode]; listed && !seen[inode] {
			held = append(held, inode)
			seen[inode] = true
		}
	}
	return held
}

// phpHandlerSocketPath reports a listener a web server hands PHP requests to:
// LiteSpeed's APVH_<user>_<handler>.sock for a PHP handler, or a PHP-FPM
// pool. The account name in a LiteSpeed socket is never taken as the handler.
func phpHandlerSocketPath(path string) bool {
	base := filepath.Base(path)
	if rest, ok := strings.CutPrefix(base, "APVH_"); ok {
		_, handler, ok := strings.Cut(rest, "_")
		return ok && strings.Contains(strings.ToLower(handler), "php")
	}
	return strings.Contains(path, "/php-fpm/") || strings.HasPrefix(base, "php") && strings.Contains(base, "fpm")
}

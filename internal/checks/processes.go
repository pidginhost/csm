package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
)

func processStatusUID(data []byte) (int, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:\t") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:\t"))
			if len(fields) == 0 {
				return 0, false
			}
			uid, err := strconv.Atoi(fields[0])
			return uid, err == nil && uid >= 0
		}
	}
	return 0, false
}

func processIdentityForUID(uid int) (string, string) {
	if uid < 0 || uid > math.MaxUint32 {
		return "", ""
	}
	// #nosec G115 -- uid is range-checked against math.MaxUint32 above.
	user := LookupUser(uint32(uid))
	if uid >= 1000 && user != "" && !strings.HasPrefix(user, "uid:") {
		return user, user
	}
	return user, ""
}

// suspiciousExeNames flags processes whose exe basename contains any of
// these substrings. Shared between the periodic CheckSuspiciousProcesses
// and the live BPF exec backend (which cannot see cmdline patterns and
// relies on exe-name + exe-path matching).
var suspiciousExeNames = []string{"defunct", "gsocket", "gs-netcat", "gs-sftp"}

// suspiciousExePaths flags processes whose exe path contains any of these
// directory prefixes. Shared with the live BPF exec backend.
var suspiciousExePaths = []string{"/tmp/", "/dev/shm/", "/.config/"}

// suspiciousCmdlinePatterns is checked only by the periodic
// CheckSuspiciousProcesses; the BPF exec backend cannot read cmdline at
// the moment of exec. Command lines name files, hosts and projects as well as
// programs, and an administrator's shell looks like an attacker's, so a match
// is High: something to review, never a reason to stop the process.
var suspiciousCmdlinePatterns = []string{
	"/bin/sh -i", "/bin/bash -i", "bash -i",
	"/dev/tcp/", "semutmerah", "gsocket",
}

// suspiciousCmdline returns the pattern a command line matches, or "".
func suspiciousCmdline(cmdline string) string {
	lower := strings.ToLower(cmdline)
	for _, s := range suspiciousCmdlinePatterns {
		if strings.Contains(lower, s) {
			return s
		}
	}
	// Never copy arbitrary option values from the unredacted command
	// line into the finding title. Keep only simple flags.
	match := netcatExec.FindStringSubmatch(cmdline)
	if match == nil {
		return ""
	}
	flags := match[2] + "-" + match[3]
	if strings.Trim(flags, "- nvluzk46") != "" {
		return match[1] + " -e"
	}
	return match[1] + " " + flags + "e"
}

// The executable link still identifies a running file after unlink. Only
// offer a root-relative lookup for a clean, absolute pathname. An exec
// event can carry a relative name, and the process may have changed cwd.
func foreignRootNote(pid int, path string) string {
	host, err := osFS.Readlink("/proc/1/ns/mnt")
	if err != nil {
		return ""
	}
	ns, err := osFS.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil || ns == host {
		return ""
	}
	note := fmt.Sprintf(", process has its own mount namespace, running executable: /proc/%d/exe", pid)
	if filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.HasSuffix(path, " (deleted)") {
		note += fmt.Sprintf(", path under process root: /proc/%d/root%s", pid, path)
	}
	return note
}

// An account can put any file at any path in a mount namespace of its own, and
// run that file from outside it as well. So a path selects a suppression rule
// only once it is shown to name the same program on this host.

// suppressionProgram returns path, the name an exec event carries, when it
// names a file of this host, for suppression rules to match, and "" otherwise.
// A process that has exited leaves nothing to compare and keeps its path.
func suppressionProgram(pid int, path string) string {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ""
	}
	own, err := foreignNamespace(pid, "user")
	if err != nil {
		if procReadFailed(err) {
			return ""
		}
		return path
	}
	if !own {
		// Only root sets up another file tree here, a CageFS jail included.
		jailed, mountErr := foreignNamespace(pid, "mnt")
		if procReadFailed(mountErr) {
			return ""
		}
		if mountErr != nil || !jailed {
			return path
		}
		if _, statErr := osFS.Stat(path); errors.Is(statErr, os.ErrNotExist) {
			return path
		}
	}
	running, err := osFS.Stat(procExePath(pid))
	if err != nil {
		return ""
	}
	if isHostProgram(pid, running, path) || (!own && jailNames(pid, path)) {
		return path
	}
	return ""
}

// linkedProgram is suppressionProgram for a /proc/PID/exe link. Its path is
// relative to the mount namespace the file was run from, which need not be the
// one of the process, and the kernel marks it once the file is deleted.
func linkedProgram(pid int, link string) string {
	if !filepath.IsAbs(link) || filepath.Clean(link) != link {
		return ""
	}
	running, err := osFS.Stat(procExePath(pid))
	if err != nil {
		return ""
	}
	path := link
	if st, ok := running.Sys().(*syscall.Stat_t); ok && st.Nlink == 0 {
		// A name can end like the mark. Once the file has no name left, the
		// kernel appends the mark, so an unchanged link ends in the real one.
		if again, err := osFS.Readlink(procExePath(pid)); err != nil || again != link {
			return ""
		}
		path = strings.TrimSuffix(link, " (deleted)")
		if runsFromMountsOf(pid, 1) {
			return path
		}
	} else if isHostProgram(pid, running, path) {
		return path
	}
	// A jail the host set up has files the host does not, such as its /tmp.
	if own, err := foreignNamespace(pid, "user"); err != nil || own {
		return ""
	}
	if jailed, err := foreignNamespace(pid, "mnt"); err != nil || !jailed {
		return ""
	}
	if _, err := osFS.Stat(path); errors.Is(err, os.ErrNotExist) && runsFromMountsOf(pid, pid) {
		return path
	}
	return ""
}

// foreignNamespace reports whether pid is outside the host's namespace of kind.
func foreignNamespace(pid int, kind string) (bool, error) {
	host, err := osFS.Readlink("/proc/1/ns/" + kind)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil // the kernel has no such namespaces
	}
	if err != nil {
		return false, err
	}
	ns, err := osFS.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, kind))
	return ns != host, err
}

// isHostProgram reports whether the program pid runs is the host's file at
// path, or root's unchanged copy of root's file, which is what CageFS runs.
func isHostProgram(pid int, running os.FileInfo, path string) bool {
	named, err := osFS.Stat(path)
	if err != nil {
		return false
	}
	if os.SameFile(running, named) {
		return true
	}
	runningUID, _, ok := sensitiveFileOwnership(running)
	namedUID, _, namedOK := sensitiveFileOwnership(named)
	if !ok || !namedOK || runningUID != 0 || namedUID != 0 || !named.Mode().IsRegular() || running.Size() != named.Size() {
		return false
	}
	a, err := osFS.Open(procExePath(pid))
	if err != nil {
		return false
	}
	defer func() { _ = a.Close() }()
	b, err := osFS.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = b.Close() }()
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		n, errA := io.ReadFull(a, bufA)
		m, errB := io.ReadFull(b, bufB)
		if !bytes.Equal(bufA[:n], bufB[:m]) {
			return false
		}
		if errA != nil || errB != nil {
			return errors.Is(errA, io.EOF) && errors.Is(errB, io.EOF) ||
				errors.Is(errA, io.ErrUnexpectedEOF) && errors.Is(errB, io.ErrUnexpectedEOF)
		}
	}
}

// jailNames reports whether path in the file tree of pid is the host's file at
// path. It follows no link: one would lead into the host's tree instead.
func jailNames(pid int, path string) bool {
	host, err := osFS.Stat(path)
	if err != nil {
		return false
	}
	root, err := safepath.OpenDir(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	dir := root
	if parent := strings.TrimPrefix(filepath.Dir(path), "/"); parent != "" {
		if dir, err = root.Walk(parent); err != nil {
			return false
		}
		defer func() { _ = dir.Close() }()
	}
	file, err := dir.OpenFile(filepath.Base(path), os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err == nil && os.SameFile(info, host)
}

// runsFromMountsOf reports whether the program pid runs lies on a mount in the
// mount table of owner. The link is then the file's real path in that table,
// also after the file is deleted.
func runsFromMountsOf(pid, owner int) bool {
	file, err := osFS.Open(procExePath(pid))
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	info, err := osFS.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", file.Fd()))
	if err != nil {
		return false
	}
	_, id, _ := strings.Cut(string(info), "mnt_id:")
	id, _, _ = strings.Cut(strings.TrimSpace(id), "\n")
	mounts, err := osFS.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", owner))
	return err == nil && id != "" && strings.Contains("\n"+string(mounts), "\n"+id+" ")
}

// EvaluateExec returns findings for a single execve event observed by the
// BPF live backend. Inputs are the (UID, PID, comm, exe, parentComm)
// tuple the kernel hook collects. It stamps the detection time because these
// findings enter the realtime bus directly. The legacy periodic checks
// (CheckSuspiciousProcesses, CheckFakeKernelThreads) keep using cmdline-aware
// detection that this function cannot replicate.
func EvaluateExec(uid uint32, pid uint32, comm, exe, parentComm string) []alert.Finding {
	var out []alert.Finding
	pidInt := int(pid)
	detectedAt := time.Now()

	if uid != 0 && len(comm) >= 2 && comm[0] == '[' && comm[len(comm)-1] == ']' {
		out = append(out, alert.Finding{
			Severity:  alert.Critical,
			Check:     "fake_kernel_thread",
			Message:   fmt.Sprintf("Non-root process masquerading as kernel thread: %s", comm),
			Details:   fmt.Sprintf("PID: %d, UID: %d, exe: %s, parent: %s", pid, uid, exe, parentComm),
			PID:       pidInt,
			Program:   suppressionProgram(pidInt, exe),
			Timestamp: detectedAt,
		})
	}

	if uid == 0 {
		return out
	}

	exeName := filepath.Base(exe)
	exeNameLower := strings.ToLower(exeName)
	for _, s := range suspiciousExeNames {
		if strings.Contains(exeNameLower, s) {
			out = append(out, alert.Finding{
				Severity:  alert.Critical,
				Check:     "suspicious_process",
				Message:   fmt.Sprintf("Suspicious process name: %s", exeName),
				Details:   fmt.Sprintf("PID: %d, UID: %d, exe: %s, comm: %s, parent: %s", pid, uid, exe, comm, parentComm),
				PID:       pidInt,
				Program:   suppressionProgram(pidInt, exe),
				Timestamp: detectedAt,
			})
			break
		}
	}

	for _, p := range suspiciousExePaths {
		if strings.Contains(exe, p) {
			out = append(out, alert.Finding{
				Severity:  alert.High,
				Check:     "suspicious_process",
				Message:   fmt.Sprintf("Process running from suspicious path: %s", exe),
				Details:   fmt.Sprintf("PID: %d, UID: %d, comm: %s, parent: %s", pid, uid, comm, parentComm) + foreignRootNote(pidInt, exe),
				PID:       pidInt,
				Program:   suppressionProgram(pidInt, exe),
				Timestamp: detectedAt,
			})
			break
		}
	}

	return out
}

// processIDs lists the process table. filepath.Glob would show a process table
// it cannot read as a host without processes. The checks that use it look for
// one process among all, so without the table they have not looked.
func processIDs(ctx context.Context, owner string) []string {
	entries, err := osFS.ReadDir("/proc")
	if err != nil {
		markCheckIncomplete(ctx, owner)
	}
	var pids []string
	for _, entry := range entries {
		if pid, atoiErr := strconv.Atoi(entry.Name()); atoiErr == nil && pid > 0 && entry.IsDir() {
			pids = append(pids, entry.Name())
		}
	}
	return pids
}

// readProcessFile reads /proc/<pid>/<name> for a check that needs it to judge
// the process. A process that has exited is an answer, any other error is not.
func readProcessFile(ctx context.Context, owner, pid, name string) ([]byte, bool) {
	data, err := osFS.ReadFile(filepath.Join("/proc", pid, name))
	if procReadFailed(err) {
		markCheckIncomplete(ctx, owner)
	}
	return data, err == nil
}

func CheckFakeKernelThreads(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	for _, pid := range processIDs(ctx, "fake_kernel_threads") {
		data, ok := readProcessFile(ctx, "fake_kernel_threads", pid, "status")
		if !ok {
			continue
		}

		var name, uid string
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "Name:\t") {
				name = strings.TrimPrefix(line, "Name:\t")
			}
			if strings.HasPrefix(line, "Uid:\t") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:\t"))
				if len(fields) > 0 {
					uid = fields[0]
				}
			}
		}

		// Kernel threads run as root (uid 0). Non-root process with
		// a name that looks like a kernel thread is suspicious.
		if uid == "0" || uid == "" {
			continue
		}

		// Read cmdline - real kernel threads have empty cmdline
		cmdline, _ := readProcessFile(ctx, "fake_kernel_threads", pid, "cmdline")
		cmdStr := strings.TrimRight(strings.ReplaceAll(string(cmdline), "\x00", " "), " ")
		safeCmdStr := redactProcCommandLine(cmdline)

		// Check if the process name contains brackets (faking kernel thread)
		// or if cmdline starts with [
		if strings.HasPrefix(cmdStr, "[") || strings.HasPrefix(name, "[") {
			// This is a non-root process masquerading as a kernel thread
			exe, _ := osFS.Readlink(filepath.Join("/proc", pid, "exe"))
			uidInt, _ := strconv.Atoi(uid)

			pidInt, _ := strconv.Atoi(pid)
			findings = append(findings, alert.Finding{
				Severity:  alert.Critical,
				Check:     "fake_kernel_thread",
				Timestamp: time.Now(),
				Message:   fmt.Sprintf("Non-root process masquerading as kernel thread: [%s]", name),
				Details:   fmt.Sprintf("PID: %s, UID: %d, exe: %s, cmdline: %s", pid, uidInt, exe, safeCmdStr),
				PID:       pidInt,
				Program:   linkedProgram(pidInt, exe),
			})
		}
	}

	return findings
}

func CheckSuspiciousProcesses(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding
	if ctx.Err() != nil {
		return nil
	}

	suspiciousNames := suspiciousExeNames
	shells := &remoteShells{ctx: ctx}
	suspiciousPaths := suspiciousExePaths
	ctx = withWebScanSites(ctx, cfg)
	roots, complete := scanWebRoots(ctx, cfg)
	// /proc names the executable at its real path, even when the
	// configured scan path is a link to a served directory.
	for i, root := range roots {
		if root.canonical != "" {
			roots[i].path = root.canonical
		}
	}
	docroots := NewDocrootIndex(webRootPaths(roots))

	// Glob discards directory read errors, making an inaccessible
	// process table look like every document-root program exited.
	procs, listErr := osFS.ReadDir("/proc")
	tableRead := listErr == nil
	done := make(map[string]bool, len(roots))
	for _, root := range roots {
		done[root.path] = true
	}
	for _, proc := range procs {
		if ctx.Err() != nil {
			break
		}
		pid := proc.Name()
		pidInt, err := strconv.Atoi(pid)
		if err != nil || pidInt <= 0 || !proc.IsDir() {
			continue
		}
		exePath := procExePath(pidInt)

		statusData, statusErr := osFS.ReadFile(filepath.Join("/proc", pid, "status"))
		var uid string
		for _, line := range strings.Split(string(statusData), "\n") {
			if strings.HasPrefix(line, "Uid:\t") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:\t"))
				if len(fields) > 0 {
					uid = fields[0]
				}
			}
		}
		if uid == "0" {
			continue // Skip root processes for this check
		}

		exe, exeErr := osFS.Readlink(exePath)
		if procReadFailed(statusErr) || procReadFailed(exeErr) {
			tableRead = false
		}
		cmdline, cmdErr := osFS.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		if cmdErr != nil {
			cmdline = nil
			if procReadFailed(cmdErr) {
				tableRead = false
			}
		}
		cmdStr := strings.TrimRight(strings.ReplaceAll(string(cmdline), "\x00", " "), " ")
		safeCmdStr := redactProcCommandLine(cmdline)

		// Check executable name
		exeName := filepath.Base(exe)
		for _, s := range suspiciousNames {
			if strings.Contains(strings.ToLower(exeName), s) {
				findings = append(findings, alert.Finding{
					Severity:  alert.Critical,
					Check:     "suspicious_process",
					Message:   fmt.Sprintf("Suspicious process name: %s", exeName),
					Timestamp: time.Now(),
					Details:   fmt.Sprintf("PID: %s, UID: %s, exe: %s, cmdline: %s", pid, uid, exe, safeCmdStr),
					PID:       pidInt,
					Program:   linkedProgram(pidInt, exe),
				})
			}
		}

		if peer := shells.peer(pid, exe, cmdline); peer != "" {
			findings = append(findings, alert.Finding{
				Severity:  alert.Critical,
				Check:     "suspicious_process",
				Message:   fmt.Sprintf("%s: %s", remoteShellMessage, exe),
				Timestamp: time.Now(),
				Details:   fmt.Sprintf("PID: %s, UID: %s, exe: %s, cmdline: %s\nTakes its commands from %s", pid, uid, exe, safeCmdStr, peer),
				PID:       pidInt,
				Program:   linkedProgram(pidInt, exe),
			})
		} else if s := suspiciousCmdline(cmdStr); s != "" {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "suspicious_process",
				Message:   fmt.Sprintf("Suspicious cmdline pattern: %s", s),
				Timestamp: time.Now(),
				Details:   fmt.Sprintf("PID: %s, UID: %s, exe: %s, cmdline: %s", pid, uid, exe, safeCmdStr),
				PID:       pidInt,
				Program:   linkedProgram(pidInt, exe),
			})
		}

		// Check executable path
		for _, s := range suspiciousPaths {
			if strings.Contains(exe, s) {
				findings = append(findings, alert.Finding{
					Severity:  alert.High,
					Check:     "suspicious_process",
					Message:   fmt.Sprintf("Process running from suspicious path: %s", exe),
					Timestamp: time.Now(),
					Details:   fmt.Sprintf("PID: %s, UID: %s, cmdline: %s", pid, uid, safeCmdStr) + foreignRootNote(pidInt, exe),
					PID:       pidInt,
					Program:   linkedProgram(pidInt, exe),
				})
				break
			}
		}

		if root := docroots.Lookup(strings.TrimSuffix(exe, " (deleted)")); root != "" {
			uidInt, err := strconv.Atoi(uid)
			if err != nil {
				delete(done, root)
				complete = false
				continue
			}
			parent := procParentComm(statusData)
			f, inspected := inspectDocrootExecChecked(cfg, pidInt, uidInt, exe, parent, docroots)
			// A clean image can still be a PHP launch. Without a parent
			// name a negative verdict cannot retire the prior warning.
			if !inspected || (parent == "" && f == nil) {
				complete = false
				delete(done, root)
			}
			if f != nil {
				findings = append(findings, *f)
			}
		}
	}
	for _, root := range roots {
		if !webScanSiteUnchanged(ctx, root.path) {
			delete(done, root.path)
			complete = false
		}
	}
	if !tableRead {
		markCheckIncomplete(ctx, "suspicious_processes")
	}
	if !complete || !tableRead || ctx.Err() != nil {
		markCheckIncomplete(ctx, logicalOwnerDocrootProcesses)
		if tableRead && ctx.Err() == nil {
			recordCompletedWebRoots(ctx, logicalOwnerDocrootProcesses, roots, done)
		}
	}
	return findings
}

// commandAbsent reports a tool that this host does not have, so the service it
// asks is not there either.
func commandAbsent(err error) bool { return errors.Is(err, exec.ErrNotFound) }

// A process can exit between enumeration and inspection.
func procReadFailed(err error) bool {
	return err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ESRCH)
}

// procParentComm returns the name of the parent of the process whose
// /proc/<pid>/status is given, or "" when it cannot be read.
func procParentComm(status []byte) string {
	for _, line := range strings.Split(string(status), "\n") {
		if ppid, ok := strings.CutPrefix(line, "PPid:"); ok {
			comm, err := osFS.ReadFile(filepath.Join("/proc", strings.TrimSpace(ppid), "comm"))
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(comm))
		}
	}
	return ""
}

func suspiciousPHPPath(cmdline []byte) string {
	title := string(cmdline)
	if strings.Contains(title, "lsphp") {
		for _, path := range []string{"/tmp/", "/dev/shm/", "/wp-content/uploads/", "/.config/"} {
			if strings.Contains(title, path) {
				return path
			}
		}
	}
	return ""
}

func isLSPHP(exe string) bool {
	return strings.HasPrefix(filepath.Base(exe), "lsphp")
}

// CheckPHPProcesses inspects running lsphp processes to detect active
// webshell execution.
func CheckPHPProcesses(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	for _, pid := range processIDs(ctx, "php_processes") {
		pidInt, _ := strconv.Atoi(pid)

		cmdline, ok := readProcessFile(ctx, "php_processes", pid, "cmdline")
		if !ok {
			continue
		}
		sus := suspiciousPHPPath(cmdline)
		if sus == "" {
			continue
		}
		// A process may already be gone. Keep its observation but
		// require a live worker before acting on it.
		exe, err := osFS.Readlink(procExePath(pidInt))
		if procReadFailed(err) {
			markCheckIncomplete(ctx, "php_processes")
			continue
		}
		if exe != "" && !isLSPHP(exe) {
			continue
		}
		safeCmdStr := redactProcCommandLine(cmdline)
		statusData, _ := osFS.ReadFile(filepath.Join("/proc", pid, "status"))
		uid, uidOK := processStatusUID(statusData)
		uidText := ""
		var proc *processctx.ProcessContext
		if uidOK {
			uidText = strconv.Itoa(uid)
			userName, account := processIdentityForUID(uid)
			proc = &processctx.ProcessContext{
				PID:     pidInt,
				UID:     uid,
				User:    userName,
				Account: account,
			}
		}

		findings = append(findings, alert.Finding{
			Severity: alert.Critical,
			Check:    "php_suspicious_execution",
			Message:  fmt.Sprintf("PHP executing from suspicious path: %s", sus),
			Details:  fmt.Sprintf("PID: %s, UID: %s, cmdline: %s", pid, uidText, safeCmdStr),
			PID:      pidInt,
			Program:  linkedProgram(pidInt, exe),
			Process:  proc,
		})
	}

	return findings
}

func redactProcCommandLine(raw []byte) string {
	return strings.TrimSpace(alert.RedactCommandLine(string(raw)))
}

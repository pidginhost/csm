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
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processctx"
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

// The path must survive JSON storage and replay without changing names.
func validProgramPath(path string) bool {
	return filepath.IsAbs(path) && utf8.ValidString(path) && filepath.Clean(path) == path
}

// ExecProgram returns path, the name an exec event carries, when it names the
// file the kernel ran, given by dev and ino, and "" otherwise. The name of a
// script is not its program, so a script gives "".
func ExecProgram(pid int, path string, dev, ino uint64) string {
	if !validProgramPath(path) {
		return ""
	}
	if named, err := osFS.Stat(path); err == nil {
		if id, _, ok := configuredIdentity(named); ok && id == (siteDirectoryID{dev, ino}) {
			return path
		}
	}
	// A CageFS copy is another file. The process can still prove it while it runs.
	running, err := osFS.Stat(procExePath(pid))
	if err != nil {
		return ""
	}
	if id, _, ok := configuredIdentity(running); ok && id == (siteDirectoryID{dev, ino}) && isHostProgram(pid, running, path) {
		return path
	}
	return ""
}

// A PID can exec another file under the same name while we read its
// command line. Only apply a rule if the same program spans the observation.
type programObservation struct {
	pid    int
	before os.FileInfo
}

func observeProgram(pid int) programObservation {
	info, _ := osFS.Stat(procExePath(pid))
	return programObservation{pid: pid, before: info}
}

// linkedProgram returns the path in a /proc/PID/exe link when it names the
// host's file, for suppression rules to match, and "" otherwise. The link is
// relative to the mount namespace the file was run from, which need not be the
// one of the process, and the kernel marks it once the file is deleted.
func (p programObservation) linkedProgram(link string) string {
	pid := p.pid
	if p.before == nil || !validProgramPath(link) {
		return ""
	}
	running, err := osFS.Stat(procExePath(pid))
	if err != nil || !SameFileVersion(p.before, running) {
		return ""
	}
	if st, ok := running.Sys().(*syscall.Stat_t); ok && st.Nlink == 0 {
		// A name can end like the mark. Once the file has no name left, the
		// kernel appends the mark, so an unchanged link ends in the real one.
		if again, err := osFS.Readlink(procExePath(pid)); err != nil || again != link || !runsFromHostMount(pid, running) {
			return ""
		}
		return strings.TrimSuffix(link, " (deleted)")
	}
	if isHostProgram(pid, running, link) {
		return link
	}
	return ""
}

// isHostProgram reports whether the program pid runs is the host's file at
// path, or root's unchanged copy of root's file, which is what CageFS runs.
func isHostProgram(pid int, running os.FileInfo, path string) bool {
	named, err := osFS.Stat(path)
	if err != nil {
		return false
	}
	if SameFileVersion(running, named) {
		return true
	}
	runningUID, _, ok := sensitiveFileOwnership(running)
	namedUID, _, namedOK := sensitiveFileOwnership(named)
	if !ok || !namedOK || runningUID != 0 || namedUID != 0 || !named.Mode().IsRegular() || running.Size() != named.Size() {
		return false
	}
	a, err := openLinkedTenantFile(procExePath(pid))
	if err != nil {
		return false
	}
	defer func() { _ = a.Close() }()
	b, err := openLinkedTenantFile(path)
	if err != nil {
		return false
	}
	defer func() { _ = b.Close() }()
	if !programUnchanged(a, running) || !programUnchanged(b, named) {
		return false
	}
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for left := running.Size(); left > 0; {
		n := min(left, int64(len(bufA)))
		if _, err := io.ReadFull(a, bufA[:n]); err != nil {
			return false
		}
		if _, err := io.ReadFull(b, bufB[:n]); err != nil || !bytes.Equal(bufA[:n], bufB[:n]) {
			return false
		}
		left -= n
	}
	return programUnchanged(a, running) && programUnchanged(b, named)
}

// Neither a PID nor a host pathname pins the file seen by the earlier stat.
func programUnchanged(file *os.File, expected os.FileInfo) bool {
	info, err := file.Stat()
	return err == nil && SameFileVersion(expected, info)
}

// runsFromHostMount reports whether the program pid runs lies on a mount of the
// host. The link is then the file's real path here, also after it is deleted.
func runsFromHostMount(pid int, running os.FileInfo) bool {
	file, err := osFS.Open(procExePath(pid))
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	if !programUnchanged(file, running) {
		return false
	}
	info, err := osFS.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", file.Fd()))
	if err != nil {
		return false
	}
	_, id, _ := strings.Cut(string(info), "mnt_id:")
	id, _, _ = strings.Cut(strings.TrimSpace(id), "\n")
	mounts, err := osFS.ReadFile("/proc/1/mountinfo")
	return err == nil && id != "" && strings.Contains("\n"+string(mounts), "\n"+id+" ")
}

const commMaxBytes = 15 // Linux TASK_COMM_LEN includes a trailing NUL.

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

	// At exec comm is the name of the program file, which the kernel may have
	// cut short of its closing bracket.
	truncated := len(comm) == commMaxBytes && !strings.Contains(comm, "]")
	if uid != 0 && strings.HasPrefix(comm, "[") && (strings.HasSuffix(comm, "]") || truncated && passesForKernelThread(comm, nil)) {
		out = append(out, alert.Finding{
			Severity:  alert.Critical,
			Check:     "fake_kernel_thread",
			Message:   fmt.Sprintf("Non-root process masquerading as kernel thread: %s", comm),
			Details:   fmt.Sprintf("PID: %d, UID: %d, exe: %s, parent: %s", pid, uid, exe, parentComm),
			PID:       pidInt,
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

// passesForKernelThread reports whether a title in brackets reads like the
// name of a kernel thread, which holds no space. Software such as Celery puts
// whole phrases in brackets. A phrase counts only when it starts with the name
// of a thread in running, the kernel's own list, which no account can change.
func passesForKernelThread(title string, running map[string]bool) bool {
	name, found := strings.CutPrefix(title, "[")
	if !found {
		return false
	}
	name, tail, _ := strings.Cut(name, "]")
	words := strings.Fields(name)
	if len(words) == 0 {
		return false
	}
	// Brackets embedded in a file name are not a standalone title.
	standalone := tail == "" || strings.TrimLeftFunc(tail, unicode.IsSpace) != tail
	return len(words) == 1 && standalone || running[kernelThreadFamily(words[0])]
}

// kernelThreadFamily cuts the CPU, device or queue off a thread name:
// kworker/0:1-events and kworker/u8:2 are both a kworker.
func kernelThreadFamily(name string) string {
	if i := strings.IndexFunc(name, func(r rune) bool { return !unicode.IsLetter(r) }); i > 0 {
		return name[:i]
	}
	return name
}

func CheckFakeKernelThreads(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding
	var titles [][2]string // command line and name of the process in findings
	running := make(map[string]bool)

	for _, pid := range processIDs(ctx, "fake_kernel_threads") {
		pidInt, _ := strconv.Atoi(pid)
		program := observeProgram(pidInt)
		data, ok := readProcessFile(ctx, "fake_kernel_threads", pid, "status")
		if !ok {
			continue
		}

		var name, uid, ppid, kthread string
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "Name:\t") {
				name = strings.TrimPrefix(line, "Name:\t")
			}
			if strings.HasPrefix(line, "PPid:\t") {
				ppid = strings.TrimPrefix(line, "PPid:\t")
			}
			if strings.HasPrefix(line, "Kthread:\t") {
				kthread = strings.TrimPrefix(line, "Kthread:\t")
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
			// Older kernels omit Kthread. Count the thread manager itself
			// as well as its children there.
			legacyThread := kthread == "" && (ppid == "2" || pid == "2" && ppid == "0")
			if uid == "0" && (kthread == "1" || legacyThread) {
				running[kernelThreadFamily(name)] = true
			}
			continue
		}

		// Read cmdline - real kernel threads have empty cmdline
		cmdline, _ := readProcessFile(ctx, "fake_kernel_threads", pid, "cmdline")
		cmdStr := strings.TrimRight(strings.ReplaceAll(string(cmdline), "\x00", " "), " ")
		safeCmdStr := redactProcCommandLine(cmdline)

		// Check if the process name contains brackets (faking kernel thread)
		// or if cmdline starts with [
		if strings.HasPrefix(cmdStr, "[") || strings.HasPrefix(name, "[") {
			exe, _ := osFS.Readlink(filepath.Join("/proc", pid, "exe"))
			uidInt, _ := strconv.Atoi(uid)

			titles = append(titles, [2]string{cmdStr, name})
			findings = append(findings, alert.Finding{
				Severity:  alert.Critical,
				Check:     "fake_kernel_thread",
				Timestamp: time.Now(),
				Message:   fmt.Sprintf("Non-root process masquerading as kernel thread: [%s]", name),
				Details:   fmt.Sprintf("PID: %s, UID: %d, exe: %s, cmdline: %s", pid, uidInt, exe, safeCmdStr),
				PID:       pidInt,
				Program:   program.linkedProgram(exe),
			})
		}
	}

	// Judge the titles once the whole process table has named the threads.
	for i, title := range titles {
		cmd, comm := title[0], title[1]
		// A truncated copy of the full title can lose its second word.
		truncated := len(comm) == commMaxBytes && strings.HasPrefix(cmd, comm)
		if !passesForKernelThread(cmd, running) && (truncated || !passesForKernelThread(comm, running)) {
			findings[i].Severity = alert.High
			findings[i].Message = fmt.Sprintf("Non-root process with a title in brackets: %s", comm)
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

		program := observeProgram(pidInt)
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

		first := len(findings)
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
			})
		} else if s := suspiciousCmdline(cmdStr); s != "" {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "suspicious_process",
				Message:   fmt.Sprintf("Suspicious cmdline pattern: %s", s),
				Timestamp: time.Now(),
				Details:   fmt.Sprintf("PID: %s, UID: %s, exe: %s, cmdline: %s", pid, uid, exe, safeCmdStr),
				PID:       pidInt,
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
				})
				break
			}
		}

		if len(findings) > first {
			path := program.linkedProgram(exe)
			for i := first; i < len(findings); i++ {
				findings[i].Program = path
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

func isLSPHP(exe string) bool {
	return strings.HasPrefix(filepath.Base(exe), "lsphp")
}

// CheckPHPProcesses inspects running lsphp processes to detect active
// webshell execution.
func CheckPHPProcesses(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding
	scripts := newPHPScripts(ctx, cfg)

	for _, pid := range processIDs(ctx, "php_processes") {
		pidInt, _ := strconv.Atoi(pid)

		program := observeProgram(pidInt)
		cmdline, ok := readProcessFile(ctx, "php_processes", pid, "cmdline")
		if !ok {
			continue
		}
		if !strings.Contains(string(cmdline), "lsphp") {
			continue
		}
		risk := scripts.judge(pid, cmdline)
		if risk == nil {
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

		message := "PHP executing from suspicious path: " + risk.place
		if risk.severity != alert.Critical {
			message = "PHP script to review, running from " + risk.place
		}
		details := fmt.Sprintf("PID: %s, UID: %s, cmdline: %s", pid, uidText, safeCmdStr)
		if risk.path != "" && !strings.Contains(string(cmdline), risk.path) {
			details += "\nScript: " + redactProcCommandLine([]byte(risk.path))
		}
		findings = append(findings, alert.Finding{
			Severity: risk.severity,
			Check:    "php_suspicious_execution",
			Message:  message,
			Details:  details,
			PID:      pidInt,
			Program:  program.linkedProgram(exe),
			Process:  proc,
		})
	}

	return findings
}

func redactProcCommandLine(raw []byte) string {
	return strings.TrimSpace(alert.RedactCommandLine(string(raw)))
}

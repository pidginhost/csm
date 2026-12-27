package processctx

import (
	"bytes"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/redact"
)

// ErrProcessGone is returned by ProcReader.Read when the /proc/<pid> tree
// no longer exists. Callers must treat this as a soft miss, not an error
// finding - short-lived processes are expected.
var ErrProcessGone = errors.New("process gone")

// ProcReader reads /proc/<pid>/{status,cmdline,exe} with a per-file deadline.
type ProcReader struct {
	root            string
	perFileDeadline time.Duration
}

// NewProcReader constructs a reader rooted at procRoot ("/proc" in production,
// a temp dir in tests). perFileDeadline bounds each individual file read.
func NewProcReader(procRoot string, perFileDeadline time.Duration) *ProcReader {
	return &ProcReader{root: procRoot, perFileDeadline: perFileDeadline}
}

// Read returns a processEntry populated from /proc/<pid>. Fields that cannot
// be read within the deadline are left at their zero value; the caller still
// gets an entry with whatever was retrievable. Returns ErrProcessGone when
// the /proc/<pid> directory does not exist.
func (r *ProcReader) Read(pid int) (processEntry, error) {
	dir := filepath.Join(r.root, strconv.Itoa(pid))
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return processEntry{}, ErrProcessGone
		}
		return processEntry{}, err
	}
	e := processEntry{PID: pid, ProcRead: true}

	if data, ok := readFileWithDeadline(filepath.Join(dir, "status"), r.perFileDeadline); ok {
		e.PPID = parseStatusPPID(string(data))
		e.UID, e.UIDKnown = parseStatusUIDKnown(string(data))
		e.Root = StatusUIDIsRoot(string(data))
		e.Comm = parseStatusName(string(data))
	}
	if data, ok := readFileWithDeadline(filepath.Join(dir, "cmdline"), r.perFileDeadline); ok {
		e.Cmdline = parseCmdline(data)
	}
	if target, ok := readlinkWithDeadline(filepath.Join(dir, "exe"), r.perFileDeadline); ok {
		e.Exe = target
	}
	if data, ok := readFileWithDeadline(filepath.Join(dir, "stat"), r.perFileDeadline); ok {
		if t, ok := r.parseStartedAt(data); ok {
			e.StartedAt = t
		}
	}
	return e, nil
}

// ReadStartedAt returns only /proc/<pid>/stat's process start time. It lets
// detector hot paths capture a lightweight PID-reuse token without reading
// status, cmdline, exe, or identity data.
func (r *ProcReader) ReadStartedAt(pid int) (time.Time, bool) {
	if pid <= 0 {
		return time.Time{}, false
	}
	path := filepath.Join(r.root, strconv.Itoa(pid), "stat")
	data, ok := readFileWithDeadline(path, r.perFileDeadline)
	if !ok {
		return time.Time{}, false
	}
	return r.parseStartedAt(data)
}

// procStatStartTime extracts field 22 of /proc/<pid>/stat (starttime in
// clock ticks since boot). Field positions are deterministic except
// that the second field (comm) is parenthesized and may contain
// arbitrary bytes including spaces -- so we anchor on the final ")"
// before splitting the rest.
func procStatStartTime(data []byte) (int64, bool) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 || end+1 >= len(data) {
		return 0, false
	}
	rest := strings.TrimSpace(string(data[end+1:]))
	fields := strings.Fields(rest)
	// rest starts at field 3 (state); starttime is field 22, i.e. index 19 in rest.
	const starttimeIdx = 19
	if len(fields) <= starttimeIdx {
		return 0, false
	}
	v, err := strconv.ParseInt(fields[starttimeIdx], 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// parseStartedAt converts /proc/<pid>/stat's starttime field into an
// absolute time using the host's boot time. Returns (zero, false) on
// any parse or btime resolution failure so callers leave the field
// unset rather than emitting bogus timestamps.
func (r *ProcReader) parseStartedAt(stat []byte) (time.Time, bool) {
	ticks, ok := procStatStartTime(stat)
	if !ok {
		return time.Time{}, false
	}
	return r.startTimeFromTicks(ticks)
}

// ProcStartOffset returns the process start time since boot from a pinned
// /proc/PID/stat. Callers comparing against recent file writes need finer
// resolution than the whole-second boot time in /proc/stat.
func ProcStartOffset(stat []byte) (time.Duration, bool) {
	ticks, ok := procStatStartTime(stat)
	if !ok {
		return 0, false
	}
	return startOffset(ticks)
}

// StartTimeFromBootNS converts a kernel task start time to the same precision
// as /proc/<pid>/stat, so both observations can identify the same process.
func (r *ProcReader) StartTimeFromBootNS(ns uint64) (time.Time, bool) {
	if ns == 0 || ns > math.MaxInt64 {
		return time.Time{}, false
	}
	ticks := int64(ns) / (int64(time.Second) / clockTicksPerSecond())
	return r.startTimeFromTicks(ticks)
}

func (r *ProcReader) startTimeFromTicks(ticks int64) (time.Time, bool) {
	offset, ok := startOffset(ticks)
	if !ok {
		return time.Time{}, false
	}
	boot, ok := r.bootTime()
	if !ok {
		return time.Time{}, false
	}
	return boot.Add(offset), true
}

func startOffset(ticks int64) (time.Duration, bool) {
	hz := clockTicksPerSecond()
	if hz <= 0 {
		return 0, false
	}
	sec := ticks / hz
	ns := (ticks % hz) * int64(time.Second) / hz
	if sec > (math.MaxInt64-ns)/int64(time.Second) {
		return 0, false
	}
	return time.Duration(sec)*time.Second + time.Duration(ns), true
}

// readFileWithDeadline reads up to 4 KiB from path; returns (data, true) on
// success or (nil, false) on any error or deadline expiry. /proc files are
// small; using ReadFile keeps the normal path simple. The generic deadline
// helper is tested with an injected slow function instead of a FIFO because
// general filesystem opens cannot be cancelled safely on every platform.
func readFileWithDeadline(path string, d time.Duration) ([]byte, bool) {
	return runBytesWithDeadline(d, func() ([]byte, error) {
		// #nosec G304 -- path is constructed from ProcReader.root + numeric PID;
		// callers only pass procfs entries under r.root.
		data, err := os.ReadFile(path)
		if len(data) > 4096 {
			data = data[:4096]
		}
		return data, err
	})
}

// procReadConcurrency bounds how many deadline-bound /proc reads run at once.
// A blocking syscall goroutine cannot be cancelled in Go, so a wedged /proc
// entry (NFS-backed, D-state) leaks its goroutine until the kernel returns --
// which may be never. The cap turns what was an unbounded leak under PID-reuse
// churn into a fixed ceiling: once it is reached, further reads fail fast
// instead of spawning more abandonable goroutines. A goroutine releases its
// slot only when its syscall finally returns, so genuinely-stuck reads keep
// their slot (correctly counting against the ceiling).
const procReadConcurrency = 64

func runBytesWithDeadline(d time.Duration, fn func() ([]byte, error)) ([]byte, bool) {
	return runProcReadWithDeadline(procReads, d, fn)
}

// readlinkWithDeadline runs Readlink in a goroutine and gives up after d.
func readlinkWithDeadline(path string, d time.Duration) (string, bool) {
	return runProcReadWithDeadline(procReads, d, func() (string, error) { return os.Readlink(path) })
}

func parseStatusName(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(line, "Name:\t"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func parseStatusPPID(s string) int {
	for _, line := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(line, "PPid:\t"); ok {
			v, _ := strconv.Atoi(strings.TrimSpace(rest))
			return v
		}
	}
	return 0
}

// StatusUIDIsRoot requires both real and effective root in the same
// procfs status snapshot. Missing credentials cannot prove ancestry.
func StatusUIDIsRoot(status string) bool {
	for line := range strings.SplitSeq(status, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			ids := strings.Fields(rest)
			return len(ids) >= 2 && ids[0] == "0" && ids[1] == "0"
		}
	}
	return false
}

func parseStatusUID(s string) int {
	uid, _ := parseStatusUIDKnown(s)
	return uid
}

func parseStatusUIDKnown(s string) (int, bool) {
	for _, line := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:\t"); ok {
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				return 0, false
			}
			v, err := strconv.Atoi(fields[0])
			return v, err == nil
		}
	}
	return 0, false
}

func parseCmdline(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
	}
	if len(out) == 0 {
		return nil
	}
	return sanitizeCmdline(out)
}

const redactedArg = "<redacted>"

const maxCmdlineArgLen = 256

var sensitiveCmdlineKeys = []string{"password", "passwd", "secret", "token", "api_key", "apikey"}

func sanitizeCmdline(args []string) []string {
	out := make([]string, 0, len(args))
	redactNext := false
	for _, arg := range args {
		lower := strings.ToLower(arg)
		if redactNext {
			out = append(out, redactedArg)
			// A secret flag here may have a value of its own.
			redactNext = isSecretFlag(lower)
			continue
		}
		redacted := false
		for _, key := range sensitiveCmdlineKeys {
			if strings.Contains(lower, key+"=") {
				prefix, _, _ := strings.Cut(arg, "=")
				out = append(out, prefix+"="+redactedArg)
				redacted = true
				break
			}
		}
		if redacted {
			continue
		}
		redactNext = isSecretFlag(lower)
		out = append(out, arg)
	}
	// Truncate last: a cut credential no longer looks like one.
	out = redact.Args(out)
	for i, arg := range out {
		out[i] = truncateCmdlineArg(strings.ReplaceAll(arg, redact.Token, redactedArg))
	}
	return out
}

func isSecretFlag(lower string) bool {
	name, dashed := strings.CutPrefix(lower, "-")
	return dashed && slices.Contains(sensitiveCmdlineKeys, strings.TrimPrefix(name, "-"))
}

func truncateCmdlineArg(arg string) string {
	if len(arg) <= maxCmdlineArgLen {
		return arg
	}
	return arg[:maxCmdlineArgLen]
}

package checks

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// auditWritersPrefix starts every note this file writes, which keeps a second
// pass over the same finding from repeating it.
const auditWritersPrefix = "Audited write access to "

const (
	rootAuthorizedKeys = "/root/.ssh/authorized_keys"
	whmAPITokensDir    = "/var/cpanel/authn/api_tokens_v2/" // #nosec G101 -- directory name, not a credential
	systemdUnitDir     = "/etc/systemd/system/"
	rootShellAuditKey  = "csm_root_shell_change"
	csmBinaryPath      = "/opt/csm/csm"
	csmConfigPath      = "/etc/csm/csm.yaml"
	legacyConfigPath   = "/opt/csm/csm.yaml"

	// auditLogTail bounds how much of each audit log file is read.
	auditLogTail = 16 << 20
	// auditWriterMax and auditWriterWindow bound the writers a note lists: a
	// second write between two checks must not hide the first.
	auditWriterMax    = 3
	auditWriterWindow = time.Hour
	// auditWriteLag is how long a file may stay open for writing before its
	// last change no longer matches the audited open.
	auditWriteLag = time.Minute
)

// auditRuleKeys maps each path CSM's audit rules watch to the rule key. A
// trailing slash covers the directory's entries.
var auditRuleKeys = func() map[string]string {
	keys := make(map[string]string)
	for _, w := range watchedFiles {
		if w.audit != "" {
			keys[strings.TrimSuffix(w.path, "*")] = w.audit
		}
	}
	return keys
}()

func auditRuleKey(path string) string {
	if key, ok := auditRuleKeys[path]; ok {
		return key
	}
	for watched, key := range auditRuleKeys {
		if strings.HasSuffix(watched, "/") && strings.HasPrefix(path, watched) {
			return key
		}
	}
	return ""
}

func auditedPath(f alert.Finding) string {
	switch f.Check {
	case "shadow_change", "root_password_change", "bulk_password_change":
		return "/etc/shadow"
	case "api_tokens":
		if f.Message == "WHM root API tokens changed" || f.Message == "WHM root cluster trust tokens changed" {
			return whmAPITokensDir
		}
	case "integrity":
		switch f.FilePath {
		case csmBinaryPath, csmConfigPath, legacyConfigPath:
			return f.FilePath
		}
	case "sensitive_file_modified", "sshd_config_change", "ssh_keys", "crontab_change", "crond_change", "suspicious_crontab":
		if filepath.Clean(f.FilePath) == f.FilePath && auditRuleKey(f.FilePath) != "" {
			return f.FilePath
		}
	}
	return ""
}

// AttributeFileChanges adds the original login user and the program behind a
// change to each finding about a file CSM's audit rules watch. Only Context
// changes: it is outside the finding's identity, so a log that rotates away
// neither re-alerts nor undoes a dismissal. Without auditd nothing is added.
func AttributeFileChanges(findings []alert.Finding) {
	wanted := make(map[int]string)
	keys := make(map[string]bool)
	for i, f := range findings {
		// The latest-state merge keeps a carried snapshot as it is.
		if f.ScanCarryForward || strings.Contains("\n"+f.Context, "\n"+auditWritersPrefix) {
			continue
		}
		if path := auditedPath(f); path != "" {
			wanted[i] = path
			keys[auditRuleKey(path)] = true
		}
	}
	if len(wanted) == 0 {
		return
	}
	writes := readAuditWrites(keys)
	for i, path := range wanted {
		f := &findings[i]
		group := writes[auditRuleKey(path)]
		note := auditWritersNote(path, f.Timestamp, group)
		if note == "" {
			continue
		}
		if f.Context != "" {
			f.Context += "\n"
		}
		f.Context += note
	}
}

// A successful open is evidence of write access, not proof of a change.
type auditWrite struct {
	at                   time.Time
	auid, uid, comm, exe string
	cwd                  string
	useCWD, createCWD    bool
	removed              bool
	names                []string
}

// paths returns the files w names, leaving out those whose directory the
// record does not tell.
func (w *auditWrite) paths() []string {
	var paths []string
	for _, name := range w.names {
		if !filepath.IsAbs(name) {
			if !filepath.IsAbs(w.cwd) {
				continue
			}
			name = filepath.Join(w.cwd, name)
		}
		paths = append(paths, filepath.Clean(name))
	}
	return paths
}

// A single-file key can identify a target even when auditd lacks a usable
// name. A directory watch or a shared key always needs a matching path.
func auditMatcher(path string, info os.FileInfo) func(*auditWrite) bool {
	key, single := auditRuleKeys[path]
	for other, otherKey := range auditRuleKeys {
		single = single && (other == path || otherKey != key)
	}
	var alias string
	switch path {
	case csmConfigPath:
		alias = legacyConfigPath
	case legacyConfigPath:
		alias = csmConfigPath
	}
	if alias != "" {
		single = false
		// Compare the link with the same snapshot that dated the change.
		if other, err := osFS.Stat(alias); err != nil || !os.SameFile(info, other) {
			alias = ""
		}
	}
	return func(w *auditWrite) bool {
		paths := w.paths()
		if len(paths) == 0 {
			return single && !w.removed
		}
		return slices.Contains(paths, path) || (alias != "" && slices.Contains(paths, alias))
	}
}

// WHM reports a change without naming the file. Its layout is undocumented,
// so consider recent logged root files and require one unambiguous match.
func auditWritersNote(path string, observed time.Time, writes []*auditWrite) string {
	if path != whmAPITokensDir {
		return auditFileNote(path, observed, writes)
	}
	candidates := make(map[string][]*auditWrite)
	for _, w := range writes {
		if !observed.IsZero() && (w.at.After(observed) || observed.Sub(w.at) > auditWriterWindow) {
			continue
		}
		for _, path := range w.paths() {
			base := filepath.Base(path)
			if strings.HasPrefix(path, whmAPITokensDir) && strings.TrimSuffix(base, filepath.Ext(base)) == "root" {
				candidates[path] = append(candidates[path], w)
			}
		}
	}
	var note string
	for path, group := range candidates {
		if match := auditFileNote(path, observed, group); match != "" {
			if note != "" {
				return ""
			}
			note = match
		}
	}
	return note
}

// A relative *at name uses the logged working directory only for AT_FDCWD.
// On a two-path call only CREATE identifies the destination unambiguously.
func auditUsesCWD(line string) (normal, create bool) {
	atCWD := func(arg string) bool {
		v := extractAuditField(line, arg)
		return v == "ffffff9c" || v == "ffffffffffffff9c"
	}
	call := extractAuditField(line, "SYSCALL")
	if call == "" {
		call = extractAuditField(line, "arch") + ":" + extractAuditField(line, "syscall")
	}
	switch call {
	case "open", "creat", "rename", "link", "unlink", "chmod", "chown", "truncate",
		"c000003e:2", "c000003e:82", "40000003:5", "40000003:38": // open, rename
		return true, true
	case "renameat", "renameat2", "linkat",
		"c000003e:264", "c000003e:316", "40000003:302", "40000003:353", "c00000b7:38", "c00000b7:276": // renameat, renameat2
		dest := atCWD("a2")
		return dest && atCWD("a0"), dest
	case "openat", "openat2", "unlinkat", "fchmodat", "fchownat",
		"c000003e:257", "40000003:295", "c00000b7:56": // openat
		cwd := atCWD("a0")
		return cwd, cwd
	}
	return false, false
}

func auditFileNote(path string, observed time.Time, writes []*auditWrite) string {
	if len(writes) == 0 {
		return ""
	}
	info, err := osFS.Lstat(path)
	if err != nil {
		return ""
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// A masked unit leads to a device, a disabled one to nothing.
		if target, err := osFS.Stat(path); err == nil {
			info = target
		}
	} else if !info.Mode().IsRegular() {
		return ""
	}
	changed, ok := lastFileChange(path)
	if !ok {
		return ""
	}
	if !observed.IsZero() && changed.After(observed) {
		return ""
	}
	// Filesystem timestamps can trail the audit clock by a kernel tick.
	latest := changed.Add(10 * time.Millisecond)
	if !observed.IsZero() && observed.Before(latest) {
		latest = observed
	}
	touches := auditMatcher(path, info)
	var newest *auditWrite
	var lines []string
	seen := make(map[string]bool)
	for _, w := range slices.Backward(writes) {
		if len(lines) == auditWriterMax || (newest != nil && newest.at.Sub(w.at) > auditWriterWindow) {
			break
		}
		if w.at.After(latest) || !touches(w) {
			continue
		}
		if newest == nil {
			// A later change the log does not have means its last writer is
			// not the one to name.
			if changed.After(w.at.Add(auditWriteLag)) {
				return ""
			}
			newest = w
		}
		who := w.describe()
		if seen[who] {
			continue
		}
		seen[who] = true
		line := w.at.Format("2006-01-02 15:04:05") + ": " + who
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	quoted := strconv.Quote(path)
	return auditWritersPrefix + quoted[1:len(quoted)-1] + "\n" + strings.Join(lines, "\n")
}

// describe names the writer. Program names are chosen by whoever ran the
// program, so they are quoted.
func (w *auditWrite) describe() string {
	login := "no login user"
	if user := auditUser(w.auid); user != "" {
		login = "login user: " + user
	}
	who := fmt.Sprintf("%s (%s), program %q", auditUser(w.uid), login, w.exe)
	if w.comm != "" && w.comm != filepath.Base(w.exe) {
		who += fmt.Sprintf(", command %q", w.comm)
	}
	return who
}

// auditUser resolves an audit uid; the kernel logs an unset one as -1.
func auditUser(raw string) string {
	uid, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || uid == 1<<32-1 {
		return ""
	}
	return LookupUser(uint32(uid))
}

// readAuditWrites returns the successful events recorded under keys, oldest
// first. A rotation since the last check moves recent events to the first
// rotated file.
func readAuditWrites(keys map[string]bool) map[string][]*auditWrite {
	writes := make(map[string][]*auditWrite)
	events := make(map[string]*auditWrite)
	for _, path := range []string{afAlgLogPath + ".1", afAlgLogPath} {
		f, err := osFS.Open(path)
		if err != nil {
			if path == afAlgLogPath {
				// A rotated file alone cannot tell us about more recent access.
				return nil
			}
			continue
		}
		complete := scanAuditWrites(f, keys, writes, events)
		_ = f.Close()
		if !complete {
			return nil
		}
	}
	for _, group := range writes {
		// Concurrent syscalls can finish in a different order than they began.
		slices.SortStableFunc(group, func(a, b *auditWrite) int { return a.at.Compare(b.at) })
	}
	return writes
}

// scanAuditWrites reports whether it read the entire tail. A partial read
// can leave an earlier writer looking like the last one.
func scanAuditWrites(f *os.File, keys map[string]bool, writes map[string][]*auditWrite, events map[string]*auditWrite) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	if skip := info.Size() - auditLogTail; skip > 0 {
		if _, err := f.Seek(skip, io.SeekStart); err != nil {
			return false
		}
	}
	lines := bufio.NewScanner(io.LimitReader(f, auditLogTail))
	lines.Buffer(nil, auditLogTail+1)
	for lines.Scan() {
		line := lines.Text()
		var node string
		if strings.HasPrefix(line, "node=") {
			node, line, _ = strings.Cut(line, " ")
		}
		switch {
		case strings.HasPrefix(line, "type=SYSCALL "):
			key := extractAuditField(line, "key")
			if !keys[key] || extractAuditField(line, "success") != "yes" {
				continue
			}
			ts, serial, ok := parseAuditMsgID(line)
			if !ok {
				continue
			}
			seconds, _ := strconv.ParseFloat(ts, 64)
			w := &auditWrite{
				at:   time.UnixMilli(int64(seconds * 1000)),
				auid: extractAuditField(line, "auid"),
				uid:  extractAuditField(line, "uid"),
				comm: extractAuditText(line, "comm"),
				exe:  extractAuditText(line, "exe"),
			}
			w.useCWD, w.createCWD = auditUsesCWD(line)
			writes[key] = append(writes[key], w)
			events[node+" "+ts+":"+serial] = w
		case len(events) > 0 && (strings.HasPrefix(line, "type=PATH ") || strings.HasPrefix(line, "type=CWD ")):
			ts, serial, ok := parseAuditMsgID(line)
			if !ok {
				continue
			}
			w := events[node+" "+ts+":"+serial]
			if w == nil {
				continue
			}
			if strings.HasPrefix(line, "type=CWD ") {
				w.cwd = extractAuditText(line, "cwd")
				continue
			}
			w.addPath(line)
		}
	}
	return lines.Err() == nil
}

func (w *auditWrite) addPath(line string) {
	line, _, _ = strings.Cut(line, "\x1d")
	useCWD := w.useCWD
	switch extractAuditField(line, "nametype") {
	case "PARENT":
		return
	case "DELETE":
		// A removal alone cannot identify the file now at that path.
		w.removed = true
		return
	case "CREATE":
		w.removed = false
		useCWD = w.createCWD
	}
	if name := extractAuditText(line, "name"); name != "" && (filepath.IsAbs(name) || useCWD) {
		w.names = append(w.names, name)
	}
}

// extractAuditText reads a field auditd hex-encodes, without quotes, when it
// holds a space, a quote or a control character.
func extractAuditText(line, key string) string {
	value := extractAuditField(line, key)
	if value == "(null)" {
		return ""
	}
	if !strings.Contains(line, " "+key+`="`) {
		if decoded := decodeHexString(value); decoded != "" {
			return decoded
		}
	}
	return value
}

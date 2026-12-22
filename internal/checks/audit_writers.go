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
	"github.com/pidginhost/csm/internal/platform"
)

// auditWritersPrefix starts every note this file writes, which keeps a second
// pass over the same finding from repeating it.
const auditWritersPrefix = "Audited write access to "

const (
	rootAuthorizedKeys = "/root/.ssh/authorized_keys"
	whmAPITokensDir    = "/var/cpanel/authn/api_tokens_v2/" // #nosec G101 -- directory name, not a credential
	csmBinaryPath      = "/opt/csm/csm"
	csmConfigPath      = "/etc/csm/csm.yaml"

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
var auditRuleKeys = map[string]string{
	"/etc/shadow":          "csm_shadow_change",
	"/etc/passwd":          "csm_passwd_change",
	"/etc/group":           "csm_group_change",
	"/etc/ssh/sshd_config": "csm_sshd_change",
	rootAuthorizedKeys:     "csm_root_ssh_keys",
	whmAPITokensDir:        "csm_whm_api_tokens",
	"/var/spool/cron/":     "csm_crontab_change",
	"/etc/cron.d/":         "csm_crond_change",
	csmBinaryPath:          "csm_binary_tamper",
	csmConfigPath:          "csm_config_tamper",
}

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

// auditedPaths returns the watched paths whose change f reports.
func auditedPaths(f alert.Finding) []string {
	switch f.Check {
	case "shadow_change", "root_password_change", "bulk_password_change":
		return []string{"/etc/shadow"}
	case "api_tokens":
		if strings.HasPrefix(f.Message, "WHM root ") && strings.HasSuffix(f.Message, " changed") {
			return []string{whmAPITokensDir}
		}
	case "integrity":
		return []string{csmBinaryPath, csmConfigPath}
	case "sensitive_file_modified", "ssh_keys", "crontab_change", "crond_change", "suspicious_crontab":
		if auditRuleKey(f.FilePath) != "" {
			return []string{f.FilePath}
		}
	}
	return nil
}

// AttributeFileChanges adds the original login user and the program behind a
// change to each finding about a file CSM's audit rules watch. Only Context
// changes: it is outside the finding's identity, so a log that rotates away
// neither re-alerts nor undoes a dismissal. Without auditd nothing is added.
func AttributeFileChanges(findings []alert.Finding) {
	wanted := make(map[int][]string)
	keys := make(map[string]bool)
	for i, f := range findings {
		// The latest-state merge keeps a carried snapshot as it is.
		if f.ScanCarryForward || strings.Contains("\n"+f.Context, "\n"+auditWritersPrefix) {
			continue
		}
		if paths := auditedPaths(f); len(paths) > 0 {
			wanted[i] = paths
			for _, path := range paths {
				keys[auditRuleKey(path)] = true
			}
		}
	}
	if len(wanted) == 0 {
		return
	}
	writes := readAuditWrites(keys)
	for i, paths := range wanted {
		f := &findings[i]
		for _, path := range paths {
			note := auditWritersNote(path, writes[auditRuleKey(path)])
			if note == "" {
				continue
			}
			if f.Context != "" {
				f.Context += "\n"
			}
			f.Context += note
		}
	}
}

// auditWrite is one audited system call that wrote to, replaced or changed
// the attributes of a watched path.
type auditWrite struct {
	at                   time.Time
	auid, uid, comm, exe string
	names                []string
}

// touches reports whether w is about path. The kernel logs the name the
// program used, which can be relative to its directory; the rule key already
// fixes the directory, so the last element decides.
func (w *auditWrite) touches(path string) bool {
	if _, exact := auditRuleKeys[path]; exact {
		return true
	}
	return slices.ContainsFunc(w.names, func(name string) bool {
		return filepath.Base(name) == filepath.Base(path)
	})
}

func auditWritersNote(path string, writes []*auditWrite) string {
	var newest *auditWrite
	var lines []string
	seen := make(map[string]bool)
	for _, w := range slices.Backward(writes) {
		if !w.touches(path) {
			continue
		}
		if newest == nil {
			// A later change the log does not have means its last writer is
			// not the one to name.
			if info, err := osFS.Stat(path); err == nil && !info.IsDir() &&
				platform.FileChanged(info).After(w.at.Add(auditWriteLag)) {
				return ""
			}
			newest = w
		}
		if len(lines) == auditWriterMax || newest.at.Sub(w.at) > auditWriterWindow {
			break
		}
		who := w.describe()
		if seen[who] {
			continue
		}
		seen[who] = true
		line := w.at.Format("2006-01-02 15:04:05") + ": " + who
		if strings.HasSuffix(path, "/") && len(w.names) > 0 {
			line += fmt.Sprintf(", file %q", w.names[len(w.names)-1])
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	return auditWritersPrefix + path + "\n" + strings.Join(lines, "\n")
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
			continue
		}
		scanAuditWrites(f, keys, writes, events)
		_ = f.Close()
	}
	return writes
}

func scanAuditWrites(f *os.File, keys map[string]bool, writes map[string][]*auditWrite, events map[string]*auditWrite) {
	info, err := f.Stat()
	if err != nil {
		return
	}
	if skip := info.Size() - auditLogTail; skip > 0 {
		if _, err := f.Seek(skip, io.SeekStart); err != nil {
			return
		}
	}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := lines.Text()
		if strings.HasPrefix(line, "node=") {
			_, line, _ = strings.Cut(line, " ")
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
			writes[key] = append(writes[key], w)
			events[ts+":"+serial] = w
		case len(events) > 0 && strings.HasPrefix(line, "type=PATH "):
			ts, serial, ok := parseAuditMsgID(line)
			if !ok {
				continue
			}
			w := events[ts+":"+serial]
			if w == nil || strings.HasPrefix(extractAuditField(line, "nametype"), "PARENT") {
				continue
			}
			if name := extractAuditText(line, "name"); name != "" {
				w.names = append(w.names, name)
			}
		}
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

package checks

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestSensitiveWriterAttribute(t *testing.T) {
	const reason = "ancestor is control panel maintenance"
	for name, tc := range map[string]struct {
		path    string
		found   alert.Severity
		writer  SensitiveWriter
		content string
		known   bool
		want    alert.Severity
	}{
		"trusted":                   {"/etc/passwd", alert.High, SensitiveWriter{0, 7, "tool", reason}, "x", true, alert.Warning},
		"not trusted":               {"/etc/passwd", alert.High, SensitiveWriter{0, 7, "tool", ""}, "x", true, alert.High},
		"not root":                  {"/etc/passwd", alert.High, SensitiveWriter{1001, 7, "tool", reason}, "x", true, alert.Critical},
		"content unknown":           {"/etc/passwd", alert.High, SensitiveWriter{0, 7, "tool", reason}, "", false, alert.High},
		"cron payload":              {"/etc/cron.d/x", alert.High, SensitiveWriter{0, 7, "tool", reason}, "* * * * * root curl x | sh\n", true, alert.High},
		"preload":                   {"/etc/ld.so.preload", alert.High, SensitiveWriter{0, 7, "tool", reason}, "/x.so\n", true, alert.High},
		"loader found by content":   {"/etc/profile.d/x.sh", alert.Critical, SensitiveWriter{0, 7, "tool", reason}, "x", true, alert.Critical},
		"already lowered":           {"/etc/passwd", alert.Warning, SensitiveWriter{0, 7, "tool", ""}, "x", true, alert.Warning},
		"already lowered, not root": {"/etc/passwd", alert.Warning, SensitiveWriter{1001, 7, "tool", ""}, "x", true, alert.Critical},
	} {
		t.Run(name, func(t *testing.T) {
			before := alert.Finding{Check: "sensitive_file_modified", Severity: tc.found, FilePath: tc.path, Details: "Class: auth"}
			f := tc.writer.Attribute(before, []byte(tc.content), tc.known)
			if f.Severity != tc.want || !strings.Contains(f.Details, "PID: 7, Comm: tool") {
				t.Fatalf("severity = %s, details %q, want %s", f.Severity, f.Details, tc.want)
			}
			if lowered := strings.Contains(f.Details, reason); lowered != (tc.want < tc.found) {
				t.Fatalf("details %q do not match the severity %s", f.Details, f.Severity)
			}
			// The PID differs every time, the change does not.
			again := tc.writer
			again.PID++
			if again.Attribute(before, []byte(tc.content), tc.known).Key() != f.Key() {
				t.Fatal("the PID is part of the identity")
			}
		})
	}
}

func TestIsOwnCrontab(t *testing.T) {
	u, err := user.Lookup("daemon")
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	uid, spool := uint32(id), cronSpoolDir()
	for name, tc := range map[string]struct {
		path string
		uid  uint32
		want bool
	}{
		"own":           {filepath.Join(spool, "daemon"), uid, true},
		"other user":    {filepath.Join(spool, "daemon"), uid + 1, false},
		"root":          {filepath.Join(spool, "root"), 0, false},
		"root for user": {filepath.Join(spool, "daemon"), 0, false},
		"no such user":  {filepath.Join(spool, "nosuchusercsm"), uid, false},
		"not a crontab": {"/etc/cron.d/daemon", uid, false},
	} {
		if got := IsOwnCrontab(tc.path, tc.uid); got != tc.want {
			t.Errorf("%s: IsOwnCrontab = %v, want %v", name, got, tc.want)
		}
	}
}

func TestIsOwnCrontabRequiresCurrentAccount(t *testing.T) {
	const uid, name = 1001, "nosuchusercsm"
	path := filepath.Join(cronSpoolDir(), name)
	withUIDCache(t, name+":x:1001:1001::/home/"+name+":/bin/sh\n")
	if !IsOwnCrontab(path, uid) {
		t.Fatal("the current local account did not match")
	}
	passwd := defaultUIDCache.path
	if err := os.Rename(passwd, passwd+".old"); err != nil {
		t.Fatal(err)
	}
	if IsOwnCrontab(path, uid) {
		t.Error("a last known name proved ownership while passwd was missing")
	}
	if err := os.Mkdir(passwd, 0o700); err != nil {
		t.Fatal(err)
	}
	if IsOwnCrontab(path, uid) {
		t.Error("a failed passwd read proved ownership")
	}
	if got := LookupUser(uid); got != name {
		t.Fatalf("lost the last known name for reports: %q", got)
	}
}

func TestIsOwnCrontabSharedUID(t *testing.T) {
	u, err := user.Lookup("daemon")
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	withUIDCache(t, "primary:x:"+u.Uid+":1::/:/bin/sh\n")
	path := filepath.Join(cronSpoolDir(), u.Username)
	if !IsOwnCrontab(path, uint32(id)) {
		t.Fatal("the login by name shares the primary login's UID")
	}
	if got := CrontabOwnerUID(path); got != uint32(id) {
		t.Errorf("owner = %d, want %d", got, id)
	}
}

func TestIsOwnCrontabCachedAlias(t *testing.T) {
	const name = "nosuchusercsm"
	withUIDCache(t, "primary:x:1001:1001::/:/bin/sh\n"+name+":x:1001:1001::/:/bin/sh\n")
	path := filepath.Join(cronSpoolDir(), name)
	if !IsOwnCrontab(path, 1001) || IsOwnCrontab(path, 1002) {
		t.Fatal("the crontab should belong to the shared UID")
	}
	if got := LookupUser(1001); got != "primary" {
		t.Fatalf("the primary name changed to %q", got)
	}
	if err := os.WriteFile(defaultUIDCache.path, []byte(name+":x:1002:1002::/:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsOwnCrontab(path, 1001) || !IsOwnCrontab(path, 1002) {
		t.Fatal("the crontab did not follow the login to its new UID")
	}
}

func TestIsCrontabTemp(t *testing.T) {
	spool := cronSpoolDir()
	for path, want := range map[string]bool{
		filepath.Join(spool, "tmp.BJbc0a"):                   true,
		filepath.Join(spool, "#tmp.node.XXXX9EM5F8"):         true,
		filepath.Join(spool, "#tmp.node.example.XXXX9EM5F8"): true,
		filepath.Join(spool, "tmp.x"):                        false,
		filepath.Join(spool, "tmp.12345~"):                   false,
		filepath.Join(spool, "tmp.BJbc0a.old"):               false,
		filepath.Join(spool, "#tmp.node.backup"):             false,
		filepath.Join(spool, "daemon"):                       false,
		filepath.Join(spool, "nosuchuser"):                   false,
		filepath.Join(spool, "tmp"):                          false,
		"/etc/cron.d/tmp.BJbc0a":                             false,
		filepath.Join(spool, "x/tmp.BJbc0a"):                 false,
	} {
		if got := IsCrontabTemp(path); got != want {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
}

func TestIsOwnCrontabUsesSystemLogin(t *testing.T) {
	withUIDCache(t, "tmp.csm123:x:1001:1001::/:/bin/sh\n"+
		"tmp.csm000:x:0:0::/:/bin/sh\n"+
		"_service:x:1002:1002::/:/bin/sh\n")
	for name, uid := range map[string]uint32{"tmp.csm123": 1001, "tmp.csm000": 0, "_service": 1002} {
		path := filepath.Join(cronSpoolDir(), name)
		if IsCrontabTemp(path) {
			t.Errorf("account %q was treated as a temporary file", name)
		}
		if got := CrontabOwnerUID(path); got != uid || IsOwnCrontab(path, uid) != (uid != 0) {
			t.Errorf("account %q has owner %d, want %d with only non-root edits deferred", name, got, uid)
		}
		if _, ok := cronSpoolOwner(path); ok {
			t.Errorf("system login %q accepted as a managed hosting account", name)
		}
	}
}

func TestCrontabTempRefreshInventory(t *testing.T) {
	for dir, name := range map[string]string{
		"var/spool/cron":          "#tmp.node.XXXXabc123",
		"var/spool/cron/crontabs": "tmp.abc123",
	} {
		t.Run(dir, func(t *testing.T) {
			root := t.TempDir()
			spool := filepath.Join(root, dir)
			withCronSpoolDir(t, spool)
			if err := os.MkdirAll(spool, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(spool, name)
			if err := os.WriteFile(path, []byte("first"), 0o600); err != nil {
				t.Fatal(err)
			}
			prev, _ := NextSensitiveDigests(nil, ExpandWatchset(root))
			if !IsCrontabTemp(path) || prev[path].ContentDigest == "" {
				t.Fatal("temporary spool entry was not inventoried")
			}
			if err := os.WriteFile(path, []byte("later"), 0o600); err != nil {
				t.Fatal(err)
			}
			cur, contents := NextSensitiveDigests(prev, ExpandWatchset(root))
			got := DiffSensitiveWatchset(prev, cur, contents, nil)
			if len(got) != 1 || got[0].FilePath != path || string(contents[path]) != "later" {
				t.Fatalf("want one change to %q, got %+v", path, got)
			}
		})
	}
}

func TestSensitiveWriterOversizedScheduledFinding(t *testing.T) {
	own, _ := OversizedFileFinding("crond_change", "/etc/cron.d/job", errAccountFileTooLarge)
	seen := SensitiveWriter{UID: 1001, PID: 7, Comm: "tool"}.Attribute(own, nil, false)
	seen.Check = "sensitive_file_modified"
	got := withWatcherEvidence(own, seen, false)
	if got.Check != own.Check || got.Severity != alert.Critical || !strings.Contains(got.Details, "PID: 7, Comm: tool") || strings.Count(got.Details, own.Details) != 1 {
		t.Fatalf("lost writer on oversized change: %+v", got)
	}
}

func TestSensitiveWriterUnreadReplacement(t *testing.T) {
	f := alert.Finding{FilePath: "/etc/cron.d/job", Severity: alert.Warning, Details: "Class: cron [demoted: only cron job run times changed]"}
	got := (SensitiveWriter{PID: 7, Comm: "tool", Ancestry: "panel"}).Attribute(f, nil, false)
	if got.Severity != alert.High || strings.Contains(got.Details, "demoted:") {
		t.Fatalf("an unread replacement was downgraded: %+v", got)
	}
}

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// rootEvent decodes a hand-laid event, so the finding sees the attributed
// uid the reader would give it.
func rootEvent(t *testing.T, tail rootTail) kmitigation.Event {
	t.Helper()
	ev, err := decodeUnexplainedRootEvent(rootEventBytes(tail))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// An euid-only raise from a php-fpm worker of uid 1001, seen at setuid.
var escalatedTail = rootTail{
	TID: 4243, UID: 1001, EUID: 0, SUID: 1001, FSUID: 0, SubEUID: 0,
	UserUID: 1001, AncUID: 1001, FileUID: rootNoID, Hook: 3, Reason: 1,
}

func TestUnexplainedRootFinding(t *testing.T) {
	ev := rootEvent(t, escalatedTail)
	f := unexplainedRootFinding(ev)
	if f.Check != "unexplained_root" || f.Severity != alert.Critical {
		t.Fatalf("finding = %s/%v, want unexplained_root Critical", f.Check, f.Severity)
	}
	if f.Message != `Process holds root that no exec, setuid call or kernel helper granted: uid=1001 exe="sh"` {
		t.Fatalf("Message = %q", f.Message)
	}
	if !f.Timestamp.Equal(ev.SeenAt) {
		t.Fatalf("Timestamp = %v, want the event time %v", f.Timestamp, ev.SeenAt)
	}
	want := strings.Join([]string{
		"Seen at: setuid call",
		"Why: No exec of a setuid or file-capability program, permitted setuid call or kernel helper gave this process root.",
		`Process: pid=4242 tid=4243 ppid=4200 comm="sh" parent="php-fpm" exe="sh"`,
		"Credentials: uid=1001 euid=0 suid=1001 fsuid=0, acting euid=0",
		"Attributed to uid 1001 from the account record.",
		"Treat the host as compromised: isolate it, keep memory and logs, and rebuild it from known-good media.",
	}, "\n")
	if f.Details != want {
		t.Fatalf("Details =\n%s\nwant\n%s", f.Details, want)
	}
	if f.DedupKey != "" {
		t.Fatalf("DedupKey = %q, want none", f.DedupKey)
	}
}

func TestUnexplainedRootFindingSeverity(t *testing.T) {
	for _, tc := range []struct {
		reason uint8
		want   alert.Severity
	}{
		{1, alert.Critical},
		{2, alert.Critical},
		{1 | 2, alert.Critical},
		{4, alert.Critical},
		{1 | 8, alert.High},
		{1 | 2 | 8, alert.Critical},
		{4 | 8, alert.Critical},
	} {
		tail := escalatedTail
		tail.Reason = tc.reason
		if tc.reason&4 != 0 {
			tail.FileUID, tail.FileMode, tail.Hook = 1001, 0o100755, 6
		}
		if got := unexplainedRootFinding(rootEvent(t, tail)).Severity; got != tc.want {
			t.Errorf("reason %#x: severity %v, want %v", tc.reason, got, tc.want)
		}
	}
}

func TestUnexplainedRootFindingExplainsEachReason(t *testing.T) {
	tail := escalatedTail
	tail.UserUID, tail.Hook, tail.Reason = 1002, 4, 1|2|8
	f := unexplainedRootFinding(rootEvent(t, tail))
	for _, want := range []string{
		"Seen at: process exit\n",
		"Why: No exec of a setuid or file-capability program, permitted setuid call or kernel helper gave this process root. ",
		"The process's user ID was changed without the kernel's account switch (account record uid=1002). ",
		"CSM's tracking table was full, so a legitimate root process can also cause this; restarting CSM resizes the table.\n",
		"Attributed to uid 1002 from the account record.",
	} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("Details lack %q:\n%s", want, f.Details)
		}
	}
}

func TestUnexplainedRootHelperFinding(t *testing.T) {
	ev := rootEvent(t, rootTail{
		TID: 4242, FileUID: 1001, FileMode: 0o100775, UserUID: 0, AncUID: rootNoID, Hook: 6, Reason: 4,
	})
	ev.Exe = "helper.sh"
	f := unexplainedRootFinding(ev)
	if f.Message != `Kernel ran a helper program from a file a user can change: owner uid=1001 file="helper.sh"` {
		t.Fatalf("Message = %q", f.Message)
	}
	for _, want := range []string{
		"Seen at: kernel helper start\n",
		"Why: The kernel started a helper from a file owned by uid 1001 with mode 0775.\n",
		"Attributed to uid 1001 from the helper file owner.",
	} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("Details lack %q:\n%s", want, f.Details)
		}
	}
	if r := unexplainedRootReport(ev); r.Message != "Kernel ran a helper program from a file a user can change: owner uid=1001" {
		t.Fatalf("report Message = %q", r.Message)
	}
}

// The summary names only the dentry: no path, so it cannot carry a
// directory an attacker chose, and newlines in names are escaped.
func TestUnexplainedRootFindingIdentitySuffix(t *testing.T) {
	ev := rootEvent(t, escalatedTail)
	const base = "Process holds root that no exec, setuid call or kernel helper granted: uid=1001"
	for _, tc := range []struct {
		exe, comm, want string
	}{
		{"php", "php-fpm", base + ` exe="php"`},
		{"", "kworker\nx", base + ` comm="kworker\nx"`},
		{"a\"b", "x", base + ` exe="a\"b"`},
	} {
		ev.Exe, ev.Comm = tc.exe, tc.comm
		f := unexplainedRootFinding(ev)
		if f.Message != tc.want {
			t.Errorf("exe=%q comm=%q: Message = %q, want %q", tc.exe, tc.comm, f.Message, tc.want)
		}
		if strings.Contains(f.Message, "\n") {
			t.Errorf("Message carries a raw newline: %q", f.Message)
		}
	}
	if r := unexplainedRootReport(ev); r.Message != base {
		t.Fatalf("report Message = %q, want no identity suffix", r.Message)
	}
}

func TestUnexplainedRootFindingWithoutAccount(t *testing.T) {
	f := unexplainedRootFinding(rootEvent(t, rootTail{UserUID: 0, AncUID: rootNoID, FileUID: rootNoID, Hook: 5, Reason: 1}))
	if !strings.Contains(f.Message, "uid=0 ") || !strings.Contains(f.Details, "Attributed to no account: every user ID in the event is root.") {
		t.Fatalf("finding = %q\n%s", f.Message, f.Details)
	}
	if f.TenantID != "" {
		t.Fatalf("all-root event attributed to %q", f.TenantID)
	}
}

// The attributed uid resolves through the shared passwd cache: a hosting
// account's uid stamps the owner, any other uid stays unattributed.
func TestUnexplainedRootFindingStampsOwner(t *testing.T) {
	withOwnerTable(t)
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1001:1001::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SwapUIDCacheForTest(passwd))
	other := escalatedTail
	other.UID, other.UserUID = 4242, 4242
	got := []alert.Finding{
		unexplainedRootFinding(rootEvent(t, escalatedTail)),
		unexplainedRootFinding(rootEvent(t, other)),
	}
	requireOwner(t, got[:1], "unexplained_root", "alice")
	requireOwner(t, got[1:], "unexplained_root", "")
}

func TestAttachUnexplainedRootProcess(t *testing.T) {
	resetProcessCtxForTest()
	t.Cleanup(resetProcessCtxForTest)
	stubProcessStartTime(t, 4242, time.Time{})
	cache, _ := ProcessCtx()
	// The cache holds the exec-time uid, which an escalation changes, so
	// the snapshot must match on pid and comm only.
	cache.PutFromExec(4242, 4200, 1001, "sh", "/usr/bin/sh")
	ev := rootEvent(t, escalatedTail)
	f := unexplainedRootFinding(ev)
	attachUnexplainedRootProcess(cache, &f, ev)
	if f.Process == nil || f.Process.PID != 4242 || f.Process.UID != 1001 {
		t.Fatalf("Process = %+v, want the cached pid 4242", f.Process)
	}

	ev.Comm = "other"
	f = unexplainedRootFinding(ev)
	attachUnexplainedRootProcess(cache, &f, ev)
	if f.Process != nil {
		t.Fatalf("a reused pid with another comm attached %+v", f.Process)
	}
}

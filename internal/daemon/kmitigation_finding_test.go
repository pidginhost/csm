//go:build linux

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

var testZerocopyEntry = kmitigation.Entry{
	ID:      "cve-2026-31431-af-alg-zerocopy",
	CVEs:    []string{"CVE-2026-31431"},
	Summary: "Refuses zero-copy writes into AF_ALG sockets (Copy Fail)",
}

func TestKernelMitigationFindingRefused(t *testing.T) {
	ev := kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, PID: 4242, PPID: 1, Comm: "php-fpm", ParentComm: "bash", Exe: "/usr/bin/php"}
	f := kernelMitigationFinding(testZerocopyEntry, ev)
	if f.Check != "kernel_mitigation" || f.Severity != alert.Critical {
		t.Fatalf("finding = %s/%v, want kernel_mitigation Critical", f.Check, f.Severity)
	}
	if f.Message != "CVE-2026-31431 exploit precondition refused: uid=1001 exe=/usr/bin/php" {
		t.Fatalf("Message = %q", f.Message)
	}
	for _, want := range []string{"cve-2026-31431-af-alg-zerocopy", "Refuses zero-copy writes", "pid=4242", "ppid=1", `comm="php-fpm"`, `parent="bash"`, "The kernel refused this call"} {
		if !strings.Contains(f.Details, want) {
			t.Errorf("Details lack %q:\n%s", want, f.Details)
		}
	}
	if f.Timestamp.IsZero() {
		t.Error("finding has no timestamp")
	}
}

func TestKernelMitigationFindingObservedNeverClaimsRefusal(t *testing.T) {
	for _, v := range []kmitigation.Verdict{kmitigation.VerdictObserved, 0} {
		ev := kmitigation.Event{Verdict: v, UID: 0, Comm: "kcapi-dgst"}
		f := kernelMitigationFinding(testZerocopyEntry, ev)
		if f.Message != "CVE-2026-31431 exploit precondition observed: uid=0 comm=kcapi-dgst" {
			t.Fatalf("verdict %d: Message = %q", v, f.Message)
		}
		if strings.Contains(f.Details, "refused") {
			t.Fatalf("verdict %d: Details claim a refusal:\n%s", v, f.Details)
		}
		if f.TenantID != "" {
			t.Fatalf("root event attributed to %q", f.TenantID)
		}
	}
}

// Kernel mitigation events resolve the uid through the shared passwd cache:
// a hosting account's uid stamps the owner, any other uid stays unattributed.
func TestKernelMitigationFindingStampsOwner(t *testing.T) {
	withOwnerTable(t)
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1001:1001::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SwapUIDCacheForTest(passwd))
	got := []alert.Finding{
		kernelMitigationFinding(testZerocopyEntry, kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, Comm: "x"}),
		kernelMitigationFinding(testZerocopyEntry, kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 4242, Comm: "x"}),
	}
	requireOwner(t, got[:1], "kernel_mitigation", "alice")
	requireOwner(t, got[1:], "kernel_mitigation", "")
}

func TestKernelMitigationFindingKeepsEventTimeAndEscapesIdentity(t *testing.T) {
	seen := time.Unix(100, 0)
	for _, ev := range []kmitigation.Event{
		{Comm: "task\nname", SeenAt: seen},
		{Exe: "/bin/file\nname", SeenAt: seen},
	} {
		f := kernelMitigationFinding(testZerocopyEntry, ev)
		if strings.Contains(f.Message, "\n") || !strings.Contains(f.Message, `\nname`) {
			t.Errorf("unsafe finding summary: %q", f.Message)
		}
		if !f.Timestamp.Equal(seen) {
			t.Errorf("timestamp = %v, want event time %v", f.Timestamp, seen)
		}
	}
}

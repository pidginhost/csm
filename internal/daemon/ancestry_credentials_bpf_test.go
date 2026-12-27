//go:build linux && bpf

package daemon

import (
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

func TestSensitiveFileRewriteRechecksAncestry(t *testing.T) {
	t.Cleanup(checks.SwapPackageEvidenceForTest())
	overridePanelToolRoots(t, nil)
	const writer, shell, tool = 300, 200, 100
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{
		writer: {"cp", shell}, shell: {"sh", tool}, tool: {"dnf", 1},
	})
	overrideProcRoot(t, root)
	write := func(prior checks.SensitiveWrite) checks.SensitiveWrite {
		t.Helper()
		w, ok := checks.EvaluateSensitiveFileRewrite(prior, "/etc/passwd", 0, writer, "cp", nil, true)
		if !ok {
			t.Fatal("no finding")
		}
		return w
	}
	first := write(checks.SensitiveWrite{})
	if first.Severity != alert.Warning {
		t.Fatal("root package ancestry did not qualify")
	}
	writeProcStatus(t, root, shell, tool, credentialLines["dropped"])
	if got := write(first).Severity; got != alert.High {
		t.Errorf("after drop = %v, want High", got)
	}
	overrideProcRoot(t, t.TempDir())
	if got := write(first).Severity; got != alert.Warning {
		t.Errorf("after exit = %v, want Warning", got)
	}
}

func TestSensitiveFileRenameRootChain(t *testing.T) {
	old := processStartedAt
	t.Cleanup(func() { processStartedAt = old })
	processStartedAt = func(int) (time.Time, bool) { return rootProcessClock.StartTimeFromBootNS(fakeStart) }
	const writer, tool = 300, 200
	const exe = "/usr/local/cpanel/bin/tool"
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{
		writer: {"mv", tool}, tool: {"panel", 1},
	})
	overrideProcRoot(t, root)
	overridePanelToolRoots(t, cpanelRoots)
	writeProcExe(t, root, tool, exe)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	ev := SensitiveFileEvent{PID: writer, Start: fakeStart}
	ev.Ancestors[0] = sensitiveAncestor{Start: fakeStart, PID: tool, Root: true}
	ev.Ancestors[1] = sensitiveAncestor{Start: fakeStart, PID: 90}
	if got := ev.provenance(); got != panelToolAncestryReason {
		t.Fatalf("panel below user: %q", got)
	}
	writeProcStatus(t, root, writer, tool, credentialLines["dropped"])
	if got := ev.provenance(); got != "" {
		t.Errorf("writer with non-root effective UID: %q", got)
	}

	overrideProcRoot(t, t.TempDir())
	ev.Ancestors[1] = sensitiveAncestor{Start: fakeStart, PID: ownPID, Root: true}
	if !ev.fromCSM() {
		t.Fatal("lost CSM through a root child")
	}
	ev.Ancestors[0].Root = false
	if ev.fromCSM() {
		t.Error("credited CSM through a non-root child")
	}
	ev.Ancestors[0].Root = true
	ev.UID = 1001
	if ev.fromCSM() {
		t.Error("credited a non-root writer to CSM")
	}
}

func TestSensitiveFileRenameWriterIdentity(t *testing.T) {
	started, self := processStartedAt, ownPID
	t.Cleanup(func() { processStartedAt, ownPID = started, self })
	ownPID = 90
	const writer, tool = 300, 200
	const exe = "/usr/local/cpanel/bin/tool"
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{writer: {"mv", tool}, tool: {"panel", 1}})
	overrideProcRoot(t, root)
	overridePanelToolRoots(t, cpanelRoots)
	writeProcExe(t, root, tool, exe)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	ev := SensitiveFileEvent{PID: writer, Start: fakeStart}
	ev.Ancestors[0] = sensitiveAncestor{Start: fakeStart, PID: tool, Root: true}
	ev.Ancestors[1] = sensitiveAncestor{Start: fakeStart, PID: ownPID, Root: true}
	processStartedAt = func(pid int) (time.Time, bool) {
		if pid == writer {
			return rootProcessClock.StartTimeFromBootNS(2 * fakeStart)
		}
		return rootProcessClock.StartTimeFromBootNS(fakeStart)
	}
	check := func(name string, want bool) {
		t.Helper()
		reason := ""
		if want {
			reason = panelToolAncestryReason
		}
		if got := ev.provenance(); got != reason {
			t.Errorf("%s: panel reason %q, want %q", name, got, reason)
		}
		if got := ev.fromCSM(); got != want {
			t.Errorf("%s: CSM child = %v, want %v", name, got, want)
		}
	}
	check("reused live writer PID", false)
	processStartedAt = func(int) (time.Time, bool) { return rootProcessClock.StartTimeFromBootNS(fakeStart) }
	check("live root writer", true)
	writeProcStatus(t, root, writer, tool, credentialLines["dropped"])
	check("live writer dropped root", false)
	gone := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{tool: {"panel", 1}})
	writeProcExe(t, gone, tool, exe)
	overrideProcRoot(t, gone)
	check("exited writer", true)
}

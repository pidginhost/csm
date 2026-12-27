//go:build linux && bpf

package daemon

import (
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/processctx"
)

func TestCachedAncestryRemembersProcCredentials(t *testing.T) {
	old := ancestryCache.Load()
	t.Cleanup(func() { wireAncestryCache(old) })
	overrideProcRoot(t, t.TempDir())
	overridePanelToolRoots(t, nil)
	const writer, shell, tool = 300, 200, 100
	for name, line := range map[string]string{
		"root":              rootUIDLine,
		"user":              credentialLines["user"],
		"dropped":           credentialLines["dropped"],
		"missing effective": "Uid:\t0\n",
		"unknown":           "",
	} {
		t.Run(name, func(t *testing.T) {
			cache := processctx.NewCache(8, time.Minute)
			wireAncestryCache(cache)
			root := fakeProc(t, map[int32]struct {
				comm string
				ppid int32
			}{
				writer: {"cp", shell}, shell: {"sh", tool}, tool: {"dnf", 90}, 90: {"bash", 1},
			})
			writeProcStatus(t, root, shell, tool, line)
			writeProcStatus(t, root, 90, 1, credentialLines["user"])
			reader := processctx.NewProcReader(root, time.Second)
			for _, pid := range []int{writer, shell, tool, 90} {
				entry, err := reader.Read(pid)
				if err != nil {
					t.Fatal(err)
				}
				cache.Put(entry)
			}
			ev := ancestryEvidenceFor(writer)
			if ev.packageManager != (name == "root") {
				t.Errorf("package proof = %v", ev.packageManager)
			}
			if name != "root" && ev.vanished {
				t.Error("untrusted chain can inherit a work directory's proof")
			}
		})
	}
}

func TestCachedAncestryChecksLiveIdentity(t *testing.T) {
	old, started := ancestryCache.Load(), processCtxReadStartedAt
	t.Cleanup(func() { wireAncestryCache(old); processCtxReadStartedAt = started })
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	overridePanelToolRoots(t, nil)
	const writer, shell, tool = 300, 200, 100
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{
		writer: {"cp", shell}, shell: {"sh", tool}, tool: {"dnf", 1},
	})
	overrideProcRoot(t, root)
	writeProcStatus(t, root, shell, tool, credentialLines["user"])
	cache.PutFromExec(tool, 1, 0, "dnf", "/usr/bin/dnf")
	cache.PutFromExec(writer, tool, 0, "cp", "/usr/bin/cp")
	if got := ancestryEvidenceFor(writer); got.packageManager {
		t.Error("cached parent bypassed a different live parent")
	}
	// A missing parent does not undo the mismatch or allow a previous
	// writer's proof to carry over.
	writeProcStatus(t, root, writer, 99, rootUIDLine)
	if got := ancestryEvidenceFor(writer); got.vanished || !got.none() {
		t.Errorf("different parent followed by exit: %+v", got)
	}
	processCtxReadStartedAt = func(int) (time.Time, bool) { return time.Unix(100, 0), true }
	for _, comm := range []string{"dnf", "cp"} {
		cache.PutFromExecStartedAt(writer, 99, 0, comm, "/usr/bin/"+comm, time.Unix(10, 0))
		if got := ancestryEvidenceFor(writer); got.vanished || !got.none() {
			t.Errorf("reused writer PID inherited old %s proof: %+v", comm, got)
		}
	}
}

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

func TestCachedAncestryRemembersObservedDropAfterExit(t *testing.T) {
	old := ancestryCache.Load()
	t.Cleanup(func() { wireAncestryCache(old) })
	overridePanelToolRoots(t, nil)
	const writer, shell, tool = 300, 200, 100
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	cache.PutFromProc(writer, shell, 0, "", "", "cp", "/usr/bin/cp", nil)
	cache.PutFromProc(shell, tool, 0, "", "", "sh", "/usr/bin/sh", nil)
	cache.PutFromProc(tool, 1, 0, "", "", "dnf", "/usr/bin/dnf", nil)
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{shell: {"sh", tool}})
	overrideProcRoot(t, root)
	if !ancestryEvidenceFor(writer).packageManager {
		t.Fatal("root shell did not qualify")
	}
	writeProcStatus(t, root, shell, tool, credentialLines["dropped"])
	if ev := ancestryEvidenceFor(writer); !ev.none() || ev.vanished {
		t.Fatalf("live shell after drop: %+v", ev)
	}
	overrideProcRoot(t, t.TempDir())
	if ev := ancestryEvidenceFor(writer); !ev.none() || ev.vanished {
		t.Errorf("exited shell regained proof: %+v", ev)
	}
}

func TestCachedAncestryDoesNotFollowReusedParent(t *testing.T) {
	old := ancestryCache.Load()
	t.Cleanup(func() { wireAncestryCache(old) })
	overrideProcRoot(t, t.TempDir())
	overridePanelToolRoots(t, nil)
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	cache.PutFromProcStartedAt(300, 200, 0, "", "", "cp", "/usr/bin/cp", nil, time.Unix(10, 0))
	for _, start := range []int64{9, 10, 11} {
		cache.PutFromProcStartedAt(200, 1, 0, "", "", "dnf", "/usr/bin/dnf", nil, time.Unix(start, 0))
		ev := ancestryEvidenceFor(300)
		if ev.packageManager != (start <= 10) || start > 10 && ev.vanished {
			t.Errorf("parent started at %d, child at 10: %+v", start, ev)
		}
	}
}

func TestCachedAncestryRecheckPreservesNewEntry(t *testing.T) {
	old, started := ancestryCache.Load(), processCtxReadStartedAt
	t.Cleanup(func() { wireAncestryCache(old); processCtxReadStartedAt = started })
	overridePanelToolRoots(t, nil)
	overrideProcRoot(t, fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{300: {"cp", 1}}))
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	cache.PutFromProcStartedAt(300, 1, 0, "", "", "cp", "/usr/bin/cp", nil, time.Unix(10, 0))
	processCtxReadStartedAt = func(pid int) (time.Time, bool) {
		cache.PutFromProcStartedAt(pid, 1, 0, "", "", "dnf", "/usr/bin/dnf", nil, time.Unix(20, 0))
		return time.Unix(20, 0), true
	}
	if got := cacheAncestryEvidence(300, nil); !got.cacheRejected {
		t.Fatal("accepted a different process")
	}
	overrideProcRoot(t, t.TempDir())
	if !ancestryEvidenceFor(300).packageManager {
		t.Fatal("rechecking the old process revoked the new process")
	}
}

func TestSensitiveFileRenameWriterIdentity(t *testing.T) {
	old, started, self := ancestryCache.Load(), processStartedAt, ownPID
	t.Cleanup(func() { wireAncestryCache(old); processStartedAt, ownPID = started, self })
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
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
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
	writeProcStatus(t, root, writer, tool, credentialLines["dropped"])
	entry, err := processctx.NewProcReader(root, time.Second).Read(writer)
	if err != nil {
		t.Fatal(err)
	}
	gone := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{tool: {"panel", 1}})
	writeProcExe(t, gone, tool, exe)
	overrideProcRoot(t, gone)
	for _, start := range []uint64{2 * fakeStart, fakeStart} {
		var ok bool
		entry.StartedAt, ok = rootProcessClock.StartTimeFromBootNS(start)
		if !ok {
			t.Fatal("no start time")
		}
		cache.Put(entry)
		check("exited writer", start != fakeStart)
	}
	cache.PutFromProcStartedAt(writer, tool, 0, "", "", "mv", "/usr/bin/mv", nil, entry.StartedAt)
	processStartedAt = func(int) (time.Time, bool) { return entry.StartedAt, true }
	overrideProcRoot(t, root)
	check("live writer dropped root", false)
	overrideProcRoot(t, gone)
	check("same writer after exit", false)
}

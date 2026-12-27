//go:build linux && bpf

package daemon

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

func TestAncestryCacheConcurrentPublication(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	cache := processctx.NewCache(8, time.Minute)
	cache.PutFromExec(987655, 1, 0, "rpm", "/usr/bin/rpm")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			wireAncestryCache(cache)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if probe := cachedAncestryEvidence; probe != nil {
				probe(987655, nil)
			}
		}
	}()
	wg.Wait()
	if ev := cachedAncestryEvidence(987655, nil); !ev.packageManager {
		t.Fatal("published cache lost package-manager evidence")
	}
}

func TestCachedPanelAncestryRequiresResolvedExe(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	const pid = 987654
	const exe = "/usr/local/cpanel/bin/tool"
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {mode: 0o755, uid: 0}})

	// sched_process_exec's filename is the requested pathname, including
	// symlinks and scripts. Only a procfs read proves the running executable.
	cache.PutFromExec(pid, 1, 0, "tool", exe)
	if ev := cachedAncestryEvidence(pid, cpanelRoots); ev.panelTool {
		t.Error("unresolved exec-event filename was trusted as panel ancestry")
	}
	cache.PutFromProc(pid, 1, 0, "", "", "tool", exe, nil)
	if ev := cachedAncestryEvidence(pid, cpanelRoots); !ev.panelTool {
		t.Error("resolved executable must retain cached panel ancestry")
	}
	cache.PutFromExec(pid, 1, 0, "tool", exe)
	if ev := cachedAncestryEvidence(pid, cpanelRoots); ev.panelTool {
		t.Error("a new exec must invalidate the previous resolved executable")
	}
	cache.PutFromProc(pid, 1, 0, "", "", "tool", "/usr/bin/sh", []string{exe})
	if ev := cachedAncestryEvidence(pid, cpanelRoots); ev.panelTool {
		t.Error("script argument must not substitute for the resolved executable")
	}
}

func TestCachedPanelAncestryAvoidsProcWalk(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	const pid = 987656
	const exe = "/usr/local/cpanel/bin/tool"
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{pid: {comm: "tool", ppid: 1}})
	overrideProcRoot(t, root)
	overridePanelToolRoots(t, cpanelRoots)
	writeProcExe(t, root, pid, exe)

	oldStat := exeStat
	t.Cleanup(func() { exeStat = oldStat })
	calls := 0
	exeStat = func(string) (os.FileMode, uint32, error) {
		calls++
		return 0o755, 0, nil
	}
	cache.PutFromProc(pid, 1, 0, "", "", "tool", exe, nil)
	if ev := ancestryEvidenceFor(pid); !ev.panelTool || calls != 1 {
		t.Fatalf("cached proof must avoid a second stat through procfs: evidence=%+v calls=%d", ev, calls)
	}

	// An unresolved cache entry proves nothing; the live resolved link can.
	cache.PutFromExec(pid, 1, 0, "tool", exe)
	calls = 0
	if ev := ancestryEvidenceFor(pid); !ev.panelTool || calls != 1 {
		t.Fatalf("unresolved cache must fall back to procfs: evidence=%+v calls=%d", ev, calls)
	}
}

// A cached UID is not a current real/effective credential pair. Exec events
// and proc enrichment must both defer to live credentials for this arm.
func TestCachedInitramfsAncestryNeedsLiveCredentials(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	const builder, writer = 987601, 987602
	overridePanelToolRoots(t, nil)
	oldW := tmpExecPkgWindow
	tmpExecPkgWindow = func(time.Time) bool { return false }
	t.Cleanup(func() { tmpExecPkgWindow = oldW })
	for _, source := range []string{"exec", "proc"} {
		for _, tc := range []struct {
			name, credentials string
			want              bool
		}{
			{"setuid", "Uid:\t1000\t0\t0\t0\n", false},
			{"dropped", "Uid:\t0\t1000\t1000\t1000\n", false},
			{"nonroot", "Uid:\t1000\t1000\t1000\t1000\n", false},
			{"unknown", "", false},
			{"root", "Uid:\t0\t0\t0\t0\n", true},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				root := fakeProc(t, map[int32]struct {
					comm string
					ppid int32
				}{writer: {"cp", builder}, builder: {"dracut", 1}})
				writeProcStatus(t, root, writer, builder, "Uid:\t0\t0\t0\t0\n")
				writeProcStatus(t, root, builder, 1, tc.credentials)
				overrideProcRoot(t, root)
				if source == "exec" {
					cache.PutFromExec(builder, 1, 0, "dracut", "/usr/bin/dracut")
				} else {
					cache.PutFromProc(builder, 1, 0, "", "", "dracut", "/usr/bin/dracut", nil)
				}
				cache.PutFromExec(writer, builder, 0, "cp", "/usr/bin/cp")
				if got, _ := demoteTmpExec(0, tmpExecAncestry(writer), time.Now()); got != tc.want {
					t.Fatalf("demotion = %v, want %v", got, tc.want)
				}
				// Reused PIDs must not inherit the cached builder's identity.
				reused := fakeProc(t, map[int32]struct {
					comm string
					ppid int32
				}{writer: {"cp", builder}, builder: {"bash", 1}})
				writeProcStatus(t, reused, writer, builder, "Uid:\t0\t0\t0\t0\n")
				writeProcStatus(t, reused, builder, 1, "Uid:\t0\t0\t0\t0\n")
				overrideProcRoot(t, reused)
				if got, _ := demoteTmpExec(0, tmpExecAncestry(writer), time.Now()); got {
					t.Fatal("stale cache demoted reused PIDs")
				}
				overrideProcRoot(t, t.TempDir())
				if got, _ := demoteTmpExec(0, tmpExecAncestry(writer), time.Now()); got {
					t.Fatal("stale cache demoted a vanished writer")
				}
			})
		}
	}
}

// The cache answers before the live walk does, so it has to stop at the same
// process.
func TestCachedAncestryStopsAtNonRoot(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	const writer, shell, tool = 987702, 987701, 987700
	const exe = "/usr/local/cpanel/bin/jailshell"
	overridePanelToolRoots(t, cpanelRoots)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o4755, 0}})
	overrideProcRoot(t, t.TempDir()) // all of them exited
	unknown := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{writer: {"cp", shell}, shell: {"bash", tool}, tool: {"rpm", 1}})
	for pid, parent := range map[int32]int32{writer: shell, shell: tool, tool: 1} {
		writeProcStatus(t, unknown, pid, parent, "")
	}

	for name, tc := range map[string]struct {
		at      int
		unknown bool
	}{
		"all root":            {},
		"writer is a user":    {at: writer},
		"shell is a user":     {at: shell},
		"tool ran as a user":  {at: tool},
		"writer user unknown": {at: writer, unknown: true},
		"shell user unknown":  {at: shell, unknown: true},
		"tool user unknown":   {at: tool, unknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			cache := processctx.NewCache(8, time.Minute)
			wireAncestryCache(cache)
			uid := func(pid int) int {
				if pid == tc.at {
					return 1000
				}
				return 0
			}
			cache.PutFromExec(writer, shell, uid(writer), "cp", "/usr/bin/cp")
			cache.PutFromExec(shell, tool, uid(shell), "bash", "/usr/bin/bash")
			cache.PutFromProc(tool, 1, uid(tool), "", "", "rpm", exe, nil)
			if tc.unknown {
				entry, err := processctx.NewProcReader(unknown, time.Second).Read(tc.at)
				if err != nil {
					t.Fatal(err)
				}
				cache.Put(entry)
			}
			want := ancestryEvidence{cacheRejected: true}
			if tc.at == 0 {
				want = ancestryEvidence{packageManager: true, panelTool: true}
			}
			if got := cachedAncestryEvidence(writer, cpanelRoots); got != want {
				t.Fatalf("evidence = %+v, want %+v", got, want)
			}
			if got, _ := ancestryProvenanceReason(writer); (got != "") != (tc.at == 0) {
				t.Fatalf("reason = %q", got)
			}
		})
	}
}

// A panel process can start as root and then become the hosting user. The
// cache keeps the user it started with, so a process that still runs has to be
// root now. One that has exited is known from the cache alone.
func TestCachedAncestryChecksRunningProcesses(t *testing.T) {
	oldCache := ancestryCache.Load()
	t.Cleanup(func() { ancestryCache.Store(oldCache) })
	const writer, shell, tool = 987712, 987711, 987710
	const exe = "/usr/local/cpanel/bin/tool"
	overridePanelToolRoots(t, cpanelRoots)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	type proc = struct {
		comm string
		ppid int32
	}
	all := map[int32]proc{writer: {"cp", shell}, shell: {"bash", tool}, tool: {"rpm", 1}}
	proven := ancestryEvidence{packageManager: true, panelTool: true}
	check := func(name string, root string, want ancestryEvidence, wantReason string) {
		t.Run(name, func(t *testing.T) {
			overrideProcRoot(t, root)
			cache := processctx.NewCache(8, time.Minute)
			wireAncestryCache(cache)
			cache.PutFromExec(writer, shell, 0, "cp", "/usr/bin/cp")
			cache.PutFromExec(shell, tool, 0, "bash", "/usr/bin/bash")
			cache.PutFromProc(tool, 1, 0, "", "", "rpm", exe, nil)
			if got := cachedAncestryEvidence(writer, cpanelRoots); got != want {
				t.Errorf("evidence = %+v, want %+v", got, want)
			}
			if got, _ := ancestryProvenanceReason(writer); got != wantReason {
				t.Errorf("reason = %q, want %q", got, wantReason)
			}
		})
	}
	check("all exited", t.TempDir(), proven, panelToolAncestryReason)
	running := fakeProc(t, all)
	writeProcExe(t, running, tool, exe)
	check("all running as root", running, proven, panelToolAncestryReason)
	changed := fakeProc(t, map[int32]proc{tool: {"perl", 1}})
	writeProcExe(t, changed, tool, "/usr/bin/perl")
	check("tool executed another program", changed, ancestryEvidence{cacheRejected: true}, "")
	renamed := fakeProc(t, all)
	writeProcExe(t, renamed, tool, "/usr/bin/rpm")
	// The panel executable is stale, but the live root chain still proves rpm.
	check("same name with a different executable", renamed, ancestryEvidence{cacheRejected: true}, pkgAncestryReason)
	for user, line := range credentialLines {
		for pid, p := range all {
			// The others have exited, so only this one can end the chain.
			root := fakeProc(t, map[int32]proc{pid: p})
			if pid == tool {
				writeProcExe(t, root, tool, exe)
			}
			writeProcStatus(t, root, pid, p.ppid, line)
			check(user+"/"+p.comm, root, ancestryEvidence{cacheRejected: true}, "")
		}
	}
	unreadable := t.TempDir()
	if err := os.MkdirAll(filepath.Join(unreadable, strconv.Itoa(shell), "status"), 0o755); err != nil {
		t.Fatal(err)
	}
	check("unreadable", unreadable, ancestryEvidence{cacheRejected: true}, "")
	// A root process whose executable cannot vouch for the panel can
	// still have a trusted package manager above it.
	cache := processctx.NewCache(8, time.Minute)
	wireAncestryCache(cache)
	cache.PutFromProc(writer, tool, 0, "", "", "cp", exe, nil)
	cache.PutFromExec(tool, 1, 0, "rpm", "/usr/bin/rpm")
	overrideExeStat(t, nil)
	live := fakeProc(t, map[int32]proc{writer: {"cp", tool}})
	writeProcExe(t, live, writer, exe)
	for _, root := range []string{live, t.TempDir()} {
		overrideProcRoot(t, root)
		if got := cacheAncestryEvidence(writer, cpanelRoots); got != (ancestryEvidence{packageManager: true}) {
			t.Errorf("unverified panel executable changed package proof: %+v", got)
		}
	}
}

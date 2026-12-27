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

// The event says who was root when the file was replaced. What the processes
// became since then, or that they are gone, does not matter.
func TestSensitiveFileRenameRootChain(t *testing.T) {
	started, self := processStartedAt, ownPID
	t.Cleanup(func() { processStartedAt, ownPID = started, self })
	const writer, tool, user = 300, 200, 90
	const exe = "/usr/local/cpanel/bin/tool"
	ownPID = tool
	overridePanelToolRoots(t, cpanelRoots)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	type process struct {
		comm string
		ppid int32
	}
	for name, tc := range map[string]struct {
		root, toolRoot bool
		writer         string // credentials now, "gone" or "reused"
		want           bool
	}{
		"root":                     {true, true, "", true},
		"writer gone":              {true, true, "gone", true},
		"PID of the writer reused": {true, true, "reused", true},
		"writer dropped root":      {false, true, "dropped", false},
		"dropped root, then gone":  {false, true, "gone", false},
		"tool of a user":           {true, false, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			procs := map[int32]struct {
				comm string
				ppid int32
			}{writer: process{"mv", tool}, tool: process{"panel", 1}}
			if tc.writer == "gone" {
				delete(procs, writer)
			}
			root := fakeProc(t, procs)
			overrideProcRoot(t, root)
			writeProcExe(t, root, tool, exe)
			if line, ok := credentialLines[tc.writer]; ok {
				writeProcStatus(t, root, writer, tool, line)
			}
			processStartedAt = func(pid int) (time.Time, bool) {
				if pid == writer && tc.writer == "reused" {
					return rootProcessClock.StartTimeFromBootNS(2 * fakeStart)
				}
				return rootProcessClock.StartTimeFromBootNS(fakeStart)
			}
			ev := SensitiveFileEvent{PID: writer, Root: tc.root, Start: fakeStart}
			ev.Ancestors[0] = sensitiveAncestor{Start: fakeStart, PID: tool, Root: tc.toolRoot}
			ev.Ancestors[1] = sensitiveAncestor{Start: fakeStart, PID: user}
			if got := ev.provenance() == panelToolAncestryReason; got != tc.want {
				t.Errorf("credited to the panel = %v, want %v", got, tc.want)
			}
			if got := ev.fromCSM(); got != tc.want {
				t.Errorf("credited to CSM = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSensitiveFileRenamePanelDropsRootAfterReplacement(t *testing.T) {
	const tool, shell, login = 200, 190, 180
	const exe = "/usr/local/cpanel/bin/tool"
	root := fakeProc(t, map[int32]struct {
		comm string
		ppid int32
	}{tool: {"tool", login}, shell: {"sh", tool}, login: {"bash", 1}})
	overrideProcRoot(t, root)
	overridePanelToolRoots(t, cpanelRoots)
	overrideExeStat(t, map[string]struct {
		mode os.FileMode
		uid  uint32
	}{exe: {0o755, 0}})
	writeProcExe(t, root, tool, exe)
	writeProcStatus(t, root, tool, login, credentialLines["dropped"])
	writeProcStatus(t, root, login, 1, credentialLines["user"])
	started := processStartedAt
	t.Cleanup(func() { processStartedAt = started })
	processStartedAt = func(int) (time.Time, bool) { return rootProcessClock.StartTimeFromBootNS(fakeStart) }

	ev := SensitiveFileEvent{PID: tool, Start: fakeStart, Root: true, Comm: "tool"}
	if got := ev.provenance(); got != panelToolAncestryReason {
		t.Errorf("panel writer = %q, want panel maintenance", got)
	}
	ev = SensitiveFileEvent{PID: 300, Start: fakeStart, Root: true, Comm: "mv"}
	ev.Ancestors[0] = sensitiveAncestor{PID: tool, Start: fakeStart, Root: true}
	if got := ev.provenance(); got != panelToolAncestryReason {
		t.Errorf("panel parent = %q, want panel maintenance", got)
	}
	// Beyond the kernel snapshot only current credentials can prove root.
	for i := range ev.Ancestors {
		ev.Ancestors[i] = sensitiveAncestor{PID: uint32(290 - i), Start: fakeStart, Root: true}
	}
	ev.Ancestors[sensitiveAncestors-1].PID = shell
	if got := ev.provenance(); got != "" {
		t.Errorf("uncaptured non-root panel process credited as %q", got)
	}
	writeProcStatus(t, root, tool, login, rootUIDLine)
	if got := ev.provenance(); got != panelToolAncestryReason {
		t.Errorf("live panel parent above snapshot = %q, want panel maintenance", got)
	}
}

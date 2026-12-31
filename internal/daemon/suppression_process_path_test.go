package daemon

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/state"
)

// The realtime exec watcher has no scan response behind it, so a rule picked
// by a directory name with a space also cancels the termination attempt.
func TestExecPathWithSpaceDoesNotSelectAnotherProgramsRule(t *testing.T) {
	for _, exe := range []string{"/home/mallory/a/gs-netcat", "/home/mallory/a /home/bob/tools/agent /gs-netcat"} {
		t.Run(exe, func(t *testing.T) {
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			sink := captureActionRecords(t)
			cfg := &config.Config{StatePath: t.TempDir()}
			cfg.AutoResponse.Enabled, cfg.AutoResponse.KillProcesses = true, true
			cfg.AutoResponse.DryRun = new(false)
			d := suppressionTestDaemon(t, cfg, []state.SuppressionRule{{Check: "suspicious_process", PathPattern: "/home/bob/tools/agent"}})
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // records the attempt, signals nothing
			d.scanCtx = ctx
			d.dispatchBatch(checks.EvaluateExec(1001, 4242, "gs-netcat", exe, "bash"))
			if len(sink.records) != 1 {
				t.Fatalf("termination attempts = %d, want 1", len(sink.records))
			}
		})
	}
}

// A task picks its own command name, so a path in it selects no rule.
func TestKernelFindingCommandNameSelectsNoPathRule(t *testing.T) {
	d := suppressionTestDaemon(t, &config.Config{}, nil)
	ev := kmitigation.Event{UID: 1001, Comm: "x /opt/agent", Exe: "x"}
	f := kernelMitigationFinding(kmitigation.Entry{ID: "test"}, ev)
	if d.store.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check, PathPattern: "/opt/agent"}}) {
		t.Errorf("%s: command name selected the path rule: %s", f.Check, f.Details)
	}
	if !d.store.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check}}) {
		t.Errorf("%s: check-wide rule no longer applies", f.Check)
	}
	f = unexplainedRootReport(ev)
	if d.store.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check, PathPattern: "/opt/agent"}}) {
		t.Errorf("%s: command name selected the path rule: %s", f.Check, f.Details)
	}
}

// Most programs have exited before their exec event is read. The event then
// still names the file that ran, and only that file selects the path rule.
func TestExitedProgramKeepsOnlyItsOwnPathRule(t *testing.T) {
	dir := t.TempDir()
	event := func(started, path string) ExecEvent {
		t.Helper()
		info, err := os.Stat(filepath.Join(dir, started))
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		b := make([]byte, execEventSize)
		binary.LittleEndian.PutUint32(b[0:], 1001)
		binary.LittleEndian.PutUint32(b[4:], 1<<30) // above any PID
		copy(b[44:44+execFilenameMax], path)        // the kernel helper reserves a terminating NUL
		binary.LittleEndian.PutUint64(b[336:], st.Ino)
		binary.LittleEndian.PutUint32(b[344:], unix.Major(st.Dev)<<20|unix.Minor(st.Dev))
		ev, err := decodeExecEvent(b)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	for _, name := range []string{"gs-netcat", "evil"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "gs-netcat")
	// A full filename field may be only a prefix, even if the prefix
	// happens to be another link to the same executable.
	prefix := path + strings.Repeat("x", max(0, execFilenameMax-len(path)))
	if err := os.Link(path, prefix); err != nil {
		t.Fatal(err)
	}
	truncated := evaluateExecEvent(event("gs-netcat", prefix+"more"))
	if len(truncated) == 0 || truncated[0].Program != "" {
		t.Fatalf("want finding without a suppression path for a full filename field, got %+v", truncated)
	}
	for started, want := range map[string]string{"gs-netcat": path, "evil": ""} {
		findings := evaluateExecEvent(event(started, path))
		if len(findings) == 0 {
			t.Fatalf("%s: no finding", started)
		}
		for _, f := range findings {
			if f.Program != want {
				t.Errorf("%s ran as %s: program = %q, want %q", started, path, f.Program, want)
			}
		}
	}
}

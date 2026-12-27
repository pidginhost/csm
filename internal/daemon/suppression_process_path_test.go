package daemon

import (
	"context"
	"testing"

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

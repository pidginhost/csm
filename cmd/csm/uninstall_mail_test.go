package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/txn"
	"github.com/pidginhost/csm/internal/eximlock"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/mailfwd/adapter"
)

// The mail workers run this binary, and their lookups and replaced originals
// live in state a purge deletes, so the revert comes before any removal.
func TestUninstallRevertsMailIntegrationsFirst(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.revertMailIntegrations = func() error {
		events = append(events, "revert mail")
		return nil
	}
	inst.operations.mailPurgeBlocker = func() error { events = append(events, "check mail"); return nil }
	inst.operations.purgeMailState = func() error { events = append(events, "purge mail"); return nil }
	if err := inst.Uninstall(true); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0] != "revert mail" {
		t.Fatalf("events = %v, want the mail revert first", events)
	}
	if len(events) < 3 || !slices.Equal(events[:3], []string{"revert mail", "check mail", "purge mail"}) {
		t.Fatalf("mail purge order = %v", events)
	}
}

func TestUninstallKeepsMailStateWithoutPurge(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.revertMailIntegrations = func() error { return nil }
	inst.operations.preflightMailPurge = func() error { t.Fatal("checked held mail without purge"); return nil }
	inst.operations.purgeMailState = func() error { t.Fatal("purged mail state without purge"); return nil }
	inst.operations.mailPurgeBlocker = func() error { t.Fatal("blocker checked without purge"); return nil }
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Dir(antispam.RecordPath), eximlock.Dir, filepath.Dir(adapter.QuarantineDir), filepath.Dir(ipmap.DefaultPath)} {
		if slices.Contains(events, "removeAll "+dir) {
			t.Errorf("uninstall without purge removed %s", dir)
		}
	}
}

func TestUninstallStopsBeforeRemovalWhenMailCannotBeReverted(t *testing.T) {
	blocker := errors.New("mail cleanup blocked")
	for name, set := range map[string]func(*installerOperations){
		"preflight fails": func(o *installerOperations) {
			o.preflightMailPurge = func() error { return blocker }
		},
		"revert fails": func(o *installerOperations) {
			o.revertMailIntegrations = func() error { return blocker }
		},
		"late delivery": func(o *installerOperations) {
			o.purgeMailState = func() error { return blocker }
		},
		"purge blocked": func(o *installerOperations) {
			o.mailPurgeBlocker = func() error { return blocker }
		},
	} {
		t.Run(name, func(t *testing.T) {
			var events []string
			inst := uninstallWithExecutable(t, &events)
			inst.operations.removeCommandLink = func(string, string) error {
				events = append(events, "unlink")
				return nil
			}
			inst.operations.revertMailIntegrations = func() error { return nil }
			inst.operations.mailPurgeBlocker = func() error { return nil }
			inst.operations.purgeMailState = func() error { events = append(events, "purge mail"); return nil }
			set(inst.operations)
			err := inst.Uninstall(true)
			if !errors.Is(err, blocker) || len(events) != 0 {
				t.Fatalf("err=%v events=%v", err, events)
			}
			if !strings.Contains(err.Error(), "systemctl start csm") {
				t.Fatalf("err = %v, want how to restart the stopped daemon", err)
			}
		})
	}
}

func TestMailPurgeBlockers(t *testing.T) {
	root := t.TempDir()
	replaced := filepath.Join(root, "replaced")
	held := filepath.Join(root, "held")
	if err := mailStateBlocksPurge(replaced, held); err != nil {
		t.Fatalf("missing directories blocked the purge: %v", err)
	}
	for _, dir := range []string{replaced, filepath.Join(held, "new"), filepath.Join(held, "cur"), filepath.Join(held, "tmp")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := mailStateBlocksPurge(replaced, held); err != nil {
		t.Fatalf("empty directories blocked the purge: %v", err)
	}
	for _, f := range []string{filepath.Join(replaced, "20261101T120000Z_%2Fetc%2Frspamd%2Flocal.d%2Factions.conf"), filepath.Join(held, "cur", "1.msg"), filepath.Join(held, "new", "2.msg")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := mailStateBlocksPurge(replaced, held)
	if err == nil || !strings.Contains(err.Error(), "1 replaced") || !strings.Contains(err.Error(), "2 held") {
		t.Fatalf("err = %v", err)
	}
}

func TestMailPurgeDoesNotRecursivelyDeleteProtectedState(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	if err := inst.Uninstall(true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{antispam.ReplacedDir, adapter.QuarantineDir, eximlock.Dir} {
		for _, event := range events {
			if dir, ok := strings.CutPrefix(event, "removeAll "); ok && strings.HasPrefix(path+"/", dir+"/") {
				t.Errorf("%s could delete protected state in %s", event, path)
			}
		}
	}
}

func TestMailPurgeRejectsLinkedStateParent(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "mail")); err != nil {
		t.Fatal(err)
	}
	if err := mailStateBlocksPurge(filepath.Join(root, "mail", "replaced"), filepath.Join(root, "held")); err == nil {
		t.Fatal("treated an unverified directory as empty")
	}
}

func TestPurgePreservesLateMailAndCopies(t *testing.T) {
	for _, late := range []string{"held/new/late", "replaced/late"} {
		t.Run(late, func(t *testing.T) {
			root := t.TempDir()
			held, replaced := filepath.Join(root, "held"), filepath.Join(root, "replaced")
			if err := os.MkdirAll(filepath.Join(held, "new"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(replaced, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := mailStateBlocksPurge(replaced, held); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, late)
			if err := os.WriteFile(path, []byte("only copy"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeEmptyMailTree(filepath.Dir(path)); err == nil {
				t.Fatal("late arrival did not block cleanup")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "only copy" {
				t.Fatal("lost late arrival")
			}
		})
	}
}

func TestRevertAntispamFencesWorkersBeforeInspectingState(t *testing.T) {
	for _, tc := range []struct {
		name             string
		facts            antispam.HostFacts
		invalidateErr    error
		result           antispam.Result
		wantRun, wantErr bool
	}{
		{name: "clean host without mail", facts: antispam.HostFacts{Record: antispam.RecordFacts{Missing: true}}},
		{name: "inspection failed", facts: antispam.HostFacts{Record: antispam.RecordFacts{Missing: true},
			Targets: []antispam.TargetFacts{{Target: antispam.Target{Path: antispam.ActionsPath}, Err: os.ErrPermission}}}, wantErr: true},
		{name: "pending apply", invalidateErr: eximlock.ErrBusy, wantErr: true},
		{name: "missing record", facts: antispam.HostFacts{Stack: antispam.StackPostfix, Record: antispam.RecordFacts{Missing: true},
			Targets: []antispam.TargetFacts{{Target: antispam.Target{Path: antispam.ActionsPath, Kind: antispam.TargetRspamdOptional}, Content: antispam.ManagedHeader + "\n"}}},
			wantRun: true, result: antispam.Result{Operation: antispam.OpUninstall, OK: true}},
		{name: "generated hooks", facts: antispam.HostFacts{Stack: antispam.StackExim, Record: antispam.RecordFacts{Missing: true}, GeneratedConf: antispam.MarkerBegin},
			wantRun: true, result: antispam.Result{Operation: antispam.OpUninstall, OK: true}},
		{name: "wrong operation", wantRun: true, wantErr: true, result: antispam.Result{Operation: antispam.OpRemove, OK: true}},
		{name: "worker busy", wantRun: true, wantErr: true, result: antispam.Result{Operation: antispam.OpUninstall, Busy: true}},
		{name: "worker failed", wantRun: true, wantErr: true, result: antispam.Result{Operation: antispam.OpUninstall, FailedStep: "preconditions"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fenced, inspected, ran bool
			err := revertAntispam(func(context.Context) error {
				fenced = true
				return tc.invalidateErr
			}, func() antispam.HostFacts {
				if !fenced || tc.invalidateErr != nil {
					t.Fatal("inspected state before canceling pending workers")
				}
				inspected = true
				return tc.facts
			}, func(_ context.Context, req antispam.Request) (antispam.Result, error) {
				if !inspected || req.Operation != antispam.OpUninstall {
					t.Fatalf("unexpected request %q", req.Operation)
				}
				ran = true
				return tc.result, nil
			})
			if !fenced || inspected != (tc.invalidateErr == nil) || ran != tc.wantRun || (err != nil) != tc.wantErr {
				t.Fatalf("fenced=%t inspected=%t ran=%t err=%v", fenced, inspected, ran, err)
			}
		})
	}
}

// A refusal before any change must not read like a failed rollback.
func TestRevertAntispamExplainsRefusal(t *testing.T) {
	facts := antispam.HostFacts{Record: antispam.RecordFacts{Content: string(antispam.EncodeRecord(""))}}
	for _, tc := range []struct {
		result antispam.Result
		want   string
	}{
		{antispam.Result{Operation: antispam.OpUninstall, FailedStep: txn.StepPreconditions, Rollback: antispam.RollbackNone, Error: "/etc/rspamd is writable by group or others"},
			"CSM did not change the spam filter settings: /etc/rspamd is writable by group or others"},
		{antispam.Result{Operation: antispam.OpUninstall, FailedStep: txn.StepRspamdReload, Rollback: antispam.RollbackVerified, Error: "reload failed"},
			txn.StepRspamdReload + " failed (rollback " + antispam.RollbackVerified + "): reload failed"},
	} {
		err := revertAntispam(func(context.Context) error { return nil },
			func() antispam.HostFacts { return facts },
			func(context.Context, antispam.Request) (antispam.Result, error) { return tc.result, nil })
		if err == nil || err.Error() != tc.want {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
	}
}

func TestHeldMailStopsPurgeBeforeReverts(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.preflightMailPurge = func() error { return errors.New("held mail") }
	inst.operations.restoreShieldOverrides = func(string) (int, error) { t.Fatal("restored PHP settings"); return 0, nil }
	inst.operations.revertMailIntegrations = func() error { t.Fatal("reverted mail"); return nil }
	if err := inst.Uninstall(true); err == nil || !strings.Contains(err.Error(), "held mail") || len(events) != 0 {
		t.Fatalf("err=%v events=%v", err, events)
	}
}

func TestPurgeLookupPreservesOperatorFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "lookup")
	outside := t.TempDir()
	path := filepath.Join(outside, "map")
	if err := os.WriteFile(path, []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if err := purgeLookup(filepath.Join(dir, "map")); err == nil {
		t.Fatal("purged a linked lookup directory")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "operator" {
		t.Fatal("lost operator file")
	}
	if err := purgeLookup(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("lookup directory remains: %v", err)
	}
}

func TestMailPurgePreflightChecksRestorableCopies(t *testing.T) {
	root := t.TempDir()
	path := antispam.ActionsPath
	target := antispam.TargetFacts{Target: antispam.Target{Path: path, Kind: antispam.TargetRspamd}, Content: antispam.ManagedHeader + "\n"}
	collect := func() antispam.HostFacts { return antispam.HostFacts{Targets: []antispam.TargetFacts{target}} }
	backup := func(stamp string) {
		name := stamp + "_%2Fetc%2Frspamd%2Flocal.d%2Factions.conf"
		if err := os.WriteFile(filepath.Join(root, name), []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backup("20261101T120000Z")
	if err := checkMailCopies(root, collect); err != nil {
		t.Fatalf("blocked a restorable copy: %v", err)
	}
	target.Content = "operator"
	if err := checkMailCopies(root, collect); err == nil {
		t.Fatal("expected a retained copy to block purge")
	}
	target.Content = antispam.ManagedHeader + "\n"
	backup("20261102T120000Z")
	if err := checkMailCopies(root, collect); err == nil {
		t.Fatal("older copy did not block purge")
	}
}

func TestMailPurgeCleansOnlyRevertedState(t *testing.T) {
	root := t.TempDir()
	guardPurged := false
	state := mailState{
		held:       filepath.Join(root, "forward", "held"),
		replaced:   filepath.Join(root, "antispam", "replaced"),
		learning:   filepath.Join(root, "antispam", "learning"),
		lookup:     filepath.Join(root, "maps", "map"),
		purgeGuard: func() error { guardPurged = true; return nil },
	}
	for _, dir := range []string{filepath.Join(state.held, "cur"), state.replaced, state.learning, filepath.Dir(state.lookup)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(state.learning, "data"), state.lookup} {
		if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.preflightMailPurge = state.preflight
	inst.operations.mailPurgeBlocker = state.blocker
	inst.operations.purgeMailState = state.purge
	for _, purge := range []bool{false, true, true} {
		if err := inst.Uninstall(purge); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(root)
		if err != nil || guardPurged != purge || (purge && len(entries) != 0) || (!purge && len(entries) != 3) {
			t.Fatalf("purge=%t guard cleared=%t entries=%v err=%v", purge, guardPurged, entries, err)
		}
	}
}

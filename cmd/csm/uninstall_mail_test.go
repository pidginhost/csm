package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	inst.operations.mailPurgeBlocker = func() error { return nil }
	if err := inst.Uninstall(true); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0] != "revert mail" {
		t.Fatalf("events = %v, want the mail revert first", events)
	}
	for _, dir := range mailStateDirs {
		if !slices.Contains(events, "removeAll "+dir) {
			t.Errorf("purge kept %s", dir)
		}
	}
}

func TestUninstallKeepsMailStateWithoutPurge(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.revertMailIntegrations = func() error { return nil }
	inst.operations.mailPurgeBlocker = func() error { t.Fatal("blocker checked without purge"); return nil }
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	for _, dir := range mailStateDirs {
		if slices.Contains(events, "removeAll "+dir) {
			t.Errorf("uninstall without purge removed %s", dir)
		}
	}
}

func TestUninstallStopsBeforeRemovalWhenMailCannotBeReverted(t *testing.T) {
	for name, set := range map[string]func(*installerOperations){
		"revert fails": func(o *installerOperations) {
			o.revertMailIntegrations = func() error { return errors.New("rspamd check failed") }
		},
		"purge blocked": func(o *installerOperations) {
			o.mailPurgeBlocker = func() error { return errors.New("2 held messages") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			var events []string
			inst := uninstallRecorder(&events, func() error { return nil })
			inst.operations.removeCommandLink = func(string, string) error {
				events = append(events, "unlink")
				return nil
			}
			inst.operations.revertMailIntegrations = func() error { return nil }
			inst.operations.mailPurgeBlocker = func() error { return nil }
			set(inst.operations)
			if err := inst.Uninstall(true); err == nil || len(events) != 0 {
				t.Fatalf("err=%v events=%v", err, events)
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

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
)

func always(int64, int64) bool { return true }

// Rows that came and went leave free pages. Only those go.
func TestCompactFirewall(t *testing.T) {
	dir := t.TempDir()
	d, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.BeginFirewallAction(journalRecord("pending", time.Now())); err != nil {
		t.Fatal(err)
	}
	var many firewall.FirewallState
	for i := range 20000 {
		many.Blocked = append(many.Blocked, firewall.BlockedEntry{IP: fmt.Sprintf("2001:db8::%x", i+1), Reason: "a reason of the usual length"})
	}
	_, revision, err := d.ReadFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = d.ReplaceFirewallState(revision, many); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReplaceFirewallState(revision, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	clock := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}
	if err = d.SaveLeaseCheckpoint(clock); err != nil {
		t.Fatal(err)
	}
	id := d.StoreID()
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, FirewallJournalPath)
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}

	size, free := int64(0), int64(0)
	if _, _, path, dueErr := CompactFirewall(dir, false, func(s, f int64) bool { size, free = s, f; return false }); dueErr != nil || path != "" {
		t.Fatalf("not due: %q, %v", path, dueErr)
	}
	if size != int64(len(before)) || free < size/2 {
		t.Fatalf("size %d, free %d of a %d-byte file", size, free, len(before))
	}
	src, dst, preview, err := CompactFirewall(dir, true, always)
	if err != nil || dst >= src/2 {
		t.Fatalf("preview %d -> %d, %v", src, dst, err)
	}
	if now, readErr := os.ReadFile(live); readErr != nil || string(now) != string(before) {
		t.Fatalf("a preview changed the live file: %v", readErr)
	}
	if !IsStateDBLeftover("state/firewall/" + filepath.Base(preview)) {
		t.Fatal("an archive would include the preview")
	}
	if _, dst, path, compactErr := CompactFirewall(dir, false, always); compactErr != nil || path != live || dst >= src/2 {
		t.Fatalf("compacted %q to %d, %v", path, dst, compactErr)
	}
	if info, statErr := os.Stat(live); statErr != nil || info.Mode().Perm() != 0o600 || info.Size() >= src/2 {
		t.Fatalf("live file %v, %v", info, statErr)
	}
	if _, err = os.Stat(preview); !os.IsNotExist(err) {
		t.Fatalf("left the preview: %v", err)
	}

	d, settled, err := OpenFirewall(dir, noMark)
	if err != nil || settled.Imported || len(settled.SetAside) != 0 || d.StoreID() != id {
		t.Fatalf("start = %+v, %v", settled, err)
	}
	defer func() { _ = d.Close() }()
	assertFirewallSnapshot(t, d, statetest.Sample(), revision+1)
	if got, readErr := d.ReadLeaseCheckpoint(); readErr != nil || got == nil || *got != clock {
		t.Fatalf("clock = %+v, %v", got, readErr)
	}
	if rec, readErr := d.FirewallActionRecord("pending"); readErr != nil || rec.Phase != firewall.JournalPlanned {
		t.Fatalf("history = %+v, %v", rec, readErr)
	}
}

func TestCompactFirewallLeavesOthersAlone(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "state")
	if _, _, path, err := CompactFirewall(missing, false, always); err != nil || path != "" {
		t.Fatalf("missing: %q, %v", path, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("created the state directory: %v", err)
	}
	damaged := t.TempDir()
	putTree(t, damaged, map[string]string{FirewallJournalPath: "not a database"})
	if _, _, _, err := CompactFirewall(damaged, false, always); err == nil {
		t.Fatal("compacted a damaged file")
	}
	if got := treeText(t, damaged); len(got) != 1 || got[FirewallJournalPath] != "not a database" {
		t.Fatalf("left %v", got)
	}
	held := t.TempDir()
	d, _, err := OpenFirewall(held, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, _, _, err = CompactFirewall(held, false, always); err == nil {
		t.Fatal("compacted a database a daemon has open")
	} else if errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

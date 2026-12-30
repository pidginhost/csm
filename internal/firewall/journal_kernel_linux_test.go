//go:build linux && nftkernel

package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/pidginhost/csm/internal/actionlog"
)

// unsyncedLog writes the real log file without waiting for the disk. A slow
// sync leaves the audit due, which is not what these tests are about.
type unsyncedLog struct{ *actionlog.FileSink }

func (s unsyncedLog) WriteDurable(r actionlog.Record) error {
	return s.WriteDurableBatch([]actionlog.Record{r})
}

func (s unsyncedLog) WriteDurableBatch(rs []actionlog.Record) error {
	for _, r := range rs {
		if err := s.Write(r); err != nil {
			return err
		}
	}
	return nil
}

func journalActionLog(t *testing.T) func() []actionlog.Record {
	t.Helper()
	logPath := actionlog.DefaultPath(t.TempDir())
	actionlog.SetSink(unsyncedLog{actionlog.NewFileSink(func() string { return logPath }, nil)}, "")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	return func() []actionlog.Record {
		t.Helper()
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		var records []actionlog.Record
		for line := range strings.Lines(string(data)) {
			var rec actionlog.Record
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatal(err)
			}
			records = append(records, rec)
		}
		return records
	}
}

// Every journaled change reaches the kernel, and its record reads back as
// applied from the rows a restart would find.
func TestKernelJournaledChanges(t *testing.T) {
	e := newKernelBatchEngine(t)
	j := &memJournal{path: filepath.Join(e.statePath, "state.json"), records: map[string]*JournalRecord{}}
	readActions := journalActionLog(t)
	e.AttachJournal(j)
	const ip, office, cidr = "203.0.113.20", "203.0.113.30", "198.51.100.0/24"
	blocked := func() bool { _, ok := kernelBlockElements(t, e, e.setBlocked)[ip]; return ok }
	count := func(name string) int {
		sets, err := e.mutableSetsLocked()
		if err != nil {
			t.Fatal(err)
		}
		elements, err := e.conn.GetSetElements(sets[name])
		if err != nil {
			t.Fatal(err)
		}
		return len(elements)
	}
	ranges := count("blocked_nets")
	for _, step := range []struct {
		name string
		call func() error
		live func() bool
	}{
		{"block", func() error { return e.BlockIPForce(ip, "abuse", SourceCLI, time.Hour) }, blocked},
		{"longer", func() error { return e.PromoteToPermanentBlock(ip, "repeat") }, blocked},
		{"unblock", func() error { return e.UnblockIP(ip) }, func() bool { return !blocked() }},
		{"nothing to unblock", func() error { return e.UnblockIP(ip) }, func() bool { return !blocked() }},
		{"block again", func() error { return e.BlockIP(ip, "mail spray", time.Hour) }, blocked},
		{"allow", func() error { return e.AllowIP(ip, "office", SourceCLI) }, func() bool { return !blocked() && count("allowed_ips") == 1 }},
		{"allow another", func() error { return e.TempAllowIP(office, "office", SourceCLI, time.Hour) }, func() bool { return count("allowed_ips") == 2 }},
		{"remove allow", func() error { return e.RemoveAllowIP(ip) }, func() bool { return count("allowed_ips") == 1 }},
		{"range", func() error { return e.BlockSubnet(cidr, "abuse", time.Hour) }, func() bool { return count("blocked_nets") > ranges }},
		{"unblock range", func() error { return e.UnblockSubnet(cidr) }, func() bool { return count("blocked_nets") == ranges }},
		{"port", func() error { return e.AllowIPPort(office, 25, "tcp", "relay", SourceCLI) }, func() bool {
			rows := j.saved().PortAllowed
			return len(rows) == 1 && rows[0] == (PortAllowEntry{IP: office, Port: 25, Proto: "tcp", Reason: "relay", Source: SourceCLI})
		}},
		{"apply", e.Apply, func() bool { return count("allowed_ips") == 1 }},
		{"block before flush", func() error { return e.BlockIPForce(ip, "abuse", SourceCLI, 0) }, blocked},
		{"flush", e.FlushBlocked, func() bool { return !blocked() }},
	} {
		before := len(j.order)
		if err := step.call(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !step.live() {
			t.Fatalf("%s did not reach the kernel", step.name)
		}
		rec := j.last(t)
		if len(j.order) != before+1 || rec.Phase != JournalApplied || rec.AuditPending {
			t.Fatalf("%s: %d new records, last %+v", step.name, len(j.order)-before, rec)
		}
		if phase, detail := rec.verdict(j.saved(), e.LeaseNow(), time.Now()); step.name != "apply" && phase != JournalApplied {
			t.Fatalf("%s reads back as %s: %s", step.name, phase, detail)
		}
	}
	actions := readActions()
	if len(actions) != len(j.order) {
		t.Fatalf("%d action records for %d changes", len(actions), len(j.order))
	}
	for i, got := range actions {
		if got.ActionID != j.order[i] || got.Result != actionlog.Applied {
			t.Fatalf("action %d: %+v", i, got)
		}
	}
	// Apply is only in the action log.
	if got := len(auditLines(t, e)); got != len(j.order)-1 {
		t.Fatalf("got %d firewall audit entries for %d actions", got, len(j.order))
	}
}

// A permanent block is becoming timed just as its eviction victim
// disappears. The retry must replace the permanent element and deliver
// both changes from a single journal intent.
func TestKernelJournalRetriesEviction(t *testing.T) {
	e := newKernelBatchEngine(t)
	e.cfg.DenyTempIPLimit = 1
	const victim, target = "2001:db8::40", "203.0.113.40"
	if err := e.BlockIPForce(victim, "temporary", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockIPForce(target, "permanent", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	j := &memJournal{path: filepath.Join(e.statePath, "state.json"), records: map[string]*JournalRecord{}}
	readActions := journalActionLog(t)
	e.AttachJournal(j)
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(path string, perm os.FileMode, state any) error {
		writeFirewallStateJSON = write
		if err := e.conn.SetDeleteElements(e.setBlocked6, []nftables.SetElement{{Key: net.ParseIP(victim)}}); err != nil {
			return err
		}
		if err := e.conn.Flush(); err != nil {
			return err
		}
		return write(path, perm, state)
	}
	if err := e.BlockIPForce(target, "replacement", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	el := kernelBlockElements(t, e, e.setBlocked)[target]
	if el.Expires <= 0 || el.Timeout > time.Hour || len(kernelBlockElements(t, e, e.setBlocked6)) != 0 {
		t.Fatalf("replacement timeout %v, %v left, IPv6 set %v", el.Timeout, el.Expires, kernelBlockElements(t, e, e.setBlocked6))
	}
	rec := j.last(t)
	if len(j.order) != 1 || rec.Phase != JournalApplied || rec.AuditPending || rec.Evicted != victim ||
		len(rec.Before.Blocked) != 2 || len(rec.After.Blocked) != 1 || rec.After.Blocked[0].IP != target || rec.After.Blocked[0].ExpiresAt.IsZero() {
		t.Fatalf("replacement record %+v", rec)
	}
	if phase, detail := rec.verdict(j.saved(), e.LeaseNow(), time.Now()); phase != JournalApplied {
		t.Fatalf("replacement reads back as %s: %s", phase, detail)
	}
	file, actions := auditLines(t, e), readActions()
	if len(file) != 4 || len(actions) != 2 {
		t.Fatalf("firewall log %+v, actions %+v", file, actions)
	}
	for i, change := range []struct{ action, ip string }{{"evict_temp", victim}, {"block", target}} {
		entry, action := file[i+2], actions[i]
		if entry.Action != change.action || action.Action != change.action || entry.IP != change.ip ||
			action.Target != change.ip || action.ActionID != rec.Request.ID || action.Result != actionlog.Applied {
			t.Fatalf("change %d: firewall entry %+v, action %+v", i, entry, action)
		}
	}
}

func TestKernelJournalFullDiskStillUnblocks(t *testing.T) {
	e := newKernelBatchEngine(t)
	const ip = "203.0.113.42"
	if err := e.BlockIPForce(ip, "operator", SourceCLI, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := kernelBlockElements(t, e, e.setBlocked)[ip]; !ok {
		t.Fatal("initial block missing")
	}
	e.AttachJournal(&memJournal{beginErr: syscall.ENOSPC})
	if err := e.UnblockIP(ip); err != nil || !errors.Is(e.JournalError(), syscall.ENOSPC) {
		t.Fatalf("unblock: %v, journal: %v", err, e.JournalError())
	}
	if _, ok := kernelBlockElements(t, e, e.setBlocked)[ip]; ok || hasBlock(readRawFirewallState(t, e), ip) {
		t.Fatal("unblock left the address in the kernel or state.json")
	}
}

// Undo and redo reach the kernel for every kind of change, and one batch
// swaps an allow for the block it replaced.
func TestKernelUndoJournaled(t *testing.T) {
	e := newKernelBatchEngine(t)
	j := &memJournal{path: filepath.Join(e.statePath, "state.json"), records: map[string]*JournalRecord{}}
	journalActionLog(t)
	e.AttachJournal(j)
	const ip, cidr = "203.0.113.20", "198.51.100.0/24"
	image := func() string {
		sets, err := e.mutableSetsLocked()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, name := range []string{"blocked_ips", "allowed_ips", "blocked_nets"} {
			elements, err := e.conn.GetSetElements(sets[name])
			if err != nil {
				t.Fatal(err)
			}
			for _, el := range elements {
				out = append(out, fmt.Sprintf("%s %x %s", name, el.Key, el.Timeout.Round(time.Minute)))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	for _, step := range []struct {
		name string
		call func() error
	}{
		{"block", func() error { return e.BlockIPForce(ip, "abuse", SourceCLI, time.Hour) }},
		{"longer", func() error { return e.PromoteToPermanentBlock(ip, "repeat") }},
		{"shorter", func() error { return e.BlockIPForce(ip, "abuse", SourceCLI, 2*time.Hour) }},
		{"allow over the block", func() error { return e.AllowIP(ip, "office", SourceCLI) }},
		{"remove allow", func() error { return e.RemoveAllowIP(ip) }},
		{"range", func() error { return e.BlockSubnet(cidr, "abuse", time.Hour) }},
		{"unblock range", func() error { return e.UnblockSubnet(cidr) }},
	} {
		before := image()
		if err := step.call(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		changed := image()
		if changed == before {
			t.Fatalf("%s did not reach the kernel", step.name)
		}
		undo, err := e.UndoJournaled(j.last(t).Request.ID)
		if err != nil {
			t.Fatalf("undo %s: %v", step.name, err)
		}
		if got := image(); got != before {
			t.Fatalf("undo %s left\n%s\nwant\n%s", step.name, got, before)
		}
		if _, err := e.UndoJournaled(undo.Request.ID); err != nil {
			t.Fatalf("redo %s: %v", step.name, err)
		}
		if got := image(); got != changed {
			t.Fatalf("redo %s left\n%s\nwant\n%s", step.name, got, changed)
		}
	}
}

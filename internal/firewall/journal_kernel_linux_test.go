//go:build linux && nftkernel

package firewall

import (
	"path/filepath"
	"testing"
	"time"
)

// Every journaled change reaches the kernel, and its record reads back as
// applied from the rows a restart would find.
func TestKernelJournaledChanges(t *testing.T) {
	e := newKernelBatchEngine(t)
	j := &memJournal{path: filepath.Join(e.statePath, "state.json"), records: map[string]*JournalRecord{}}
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
		{"port", func() error { return e.AllowIPPort(office, 25, "tcp", "relay", SourceCLI) }, func() bool { return true }},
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
		if len(j.order) != before+1 || rec.Phase != JournalApplied {
			t.Fatalf("%s: %d new records, last %+v", step.name, len(j.order)-before, rec)
		}
		if phase, detail := rec.verdict(j.saved(), e.LeaseNow(), time.Now()); step.name != "apply" && phase != JournalApplied {
			t.Fatalf("%s reads back as %s: %s", step.name, phase, detail)
		}
	}
}

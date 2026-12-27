//go:build linux && nftkernel

package firewall

import (
	"testing"
	"time"

	"github.com/google/nftables"
)

// kernelStaleTimer gives the element of ip the timeout a restored dump
// would: the time it had left when the dump was taken, more than its row
// has left now.
func kernelStaleTimer(t *testing.T, e *Engine, ip string, timeout time.Duration) {
	t.Helper()
	set, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.conn.SetDeleteElements(set, []nftables.SetElement{{Key: key}}); err != nil {
		t.Fatal(err)
	}
	if err = e.conn.SetAddElements(set, []nftables.SetElement{{Key: key, Timeout: timeout}}); err != nil {
		t.Fatal(err)
	}
	if err = e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
}

func kernelRowProvesElement(t *testing.T, e *Engine, ip string) bool {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	snap, err := e.blockSnapshotLocked()
	if err != nil {
		t.Fatal(err)
	}
	observed, live := snap.live[ip]
	return snap.proves(snap.blocked[stateIPKey(ip)], observed, live)
}

// A ruleset restored from a dump gives each timed block the time it had
// left when the dump was taken, so no row proves its element any more.
// Retiming puts every element back on its row's time in each family,
// keeps a permanent block permanent, and drops an element no row names.
func TestKernelRetimeBlocksRestoresRowLifetimes(t *testing.T) {
	e := newKernelBatchEngine(t)
	v4, v6 := kernelBlockMember("act_retime4", "203.0.113.70", time.Hour), kernelBlockMember("act_retime6", "2001:db8::70", time.Hour)
	if results, err := e.ApplyBlockBatch([]BlockMember{v4, v6}); err != nil || effects(results) != "applied/ applied/" {
		t.Fatalf("batch = %+v, %v", results, err)
	}
	if err := e.BlockIPForce("203.0.113.71", "operator", "", 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockIPForce("203.0.113.72", "operator", "", 0); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{v4.IP, v6.IP, "203.0.113.71"} {
		kernelStaleTimer(t, e, ip, 2*time.Hour)
	}
	if err := e.conn.SetAddElements(e.setBlocked, []nftables.SetElement{{Key: []byte{203, 0, 113, 79}, Timeout: time.Hour}}); err != nil {
		t.Fatal(err)
	}
	if err := e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if kernelRowProvesElement(t, e, v4.IP) || kernelRowProvesElement(t, e, v6.IP) {
		t.Fatal("a row proved an element with a stale timer")
	}

	// A restart with IPv6 disabled leaves no reference to the set that
	// the rollback restores. Retiming must bind it again for later batches.
	e.setBlocked6 = nil
	if err := e.RetimeBlocks(); err != nil {
		t.Fatal(err)
	}
	if !kernelRowProvesElement(t, e, v4.IP) || !kernelRowProvesElement(t, e, v6.IP) {
		t.Fatal("a retimed element does not prove its row")
	}
	elements := kernelBlockElements(t, e, e.setBlocked)
	if left := elements["203.0.113.71"].Expires; left <= 29*time.Minute || left > 30*time.Minute {
		t.Fatalf("the operator's temporary block has %v left, want its row's 30 minutes", left)
	}
	if el, held := elements["203.0.113.72"]; !held || el.Timeout != 0 || el.Expires != 0 {
		t.Fatalf("the permanent block = %+v, held %v; want it without a timeout", el, held)
	}
	if _, held := elements["203.0.113.79"]; held {
		t.Fatal("an element no row names survived the retiming")
	}
}

// Over a real ruleset: a block that ended while the host was down is in the
// kernel during the hold and gone after the release, a range and an address
// placed during it stay, and the address keeps its row's time.
func TestKernelReleasedClockCorrectsTheBlockedSets(t *testing.T) {
	e := newKernelBatchEngine(t)
	const down = 72 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{{IP: "203.0.113.75", Reason: "ended", ExpiresAt: saved.Add(23 * time.Hour)}}})
	e.HoldClock(saved)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if _, held := kernelBlockElements(t, e, e.setBlocked)["203.0.113.75"]; !held {
		t.Fatal("the block was not restored during the hold")
	}
	if err := e.BlockIPForce("203.0.113.76", "operator", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockSubnet("198.51.100.0/24", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	if n := e.CleanExpiredSubnets(); n != 0 || !e.IsSubnetBlocked("198.51.100.0/24") {
		t.Errorf("the cleanup ended %d ranges", n)
	}
	elements := kernelBlockElements(t, e, e.setBlocked)
	if _, held := elements["203.0.113.75"]; held {
		t.Error("a block that ended while the host was down is still in the kernel")
	}
	if left := elements["203.0.113.76"].Expires; left <= 59*time.Minute || left > time.Hour {
		t.Errorf("the new block has %v left, want its hour", left)
	}
	if !kernelRowProvesElement(t, e, "203.0.113.76") {
		t.Error("the new block's row does not prove its element")
	}
}

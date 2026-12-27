//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

// While the clock is held only elapsed time counts: a wall clock past every
// expiry ends no block, range or allow. Once released, the wall clock counts
// again and the lease does not lead it.
func TestHeldClockEndsNoBlockEarly(t *testing.T) {
	// The wall reads three hours past the saved time.
	start, elapsed := time.Now(), time.Duration(0)
	at := start.Add(-3 * time.Hour).Round(0)
	dir := t.TempDir()
	writeEngineStateFile(t, dir, FirewallState{
		Blocked:    []BlockedEntry{{IP: "203.0.113.2", Reason: "auto-block", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}},
		BlockedNet: []SubnetEntry{{CIDR: "198.51.100.0/24", Reason: "auto-block", Source: SourceAutoResponse, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}},
		Allowed:    []AllowedEntry{{IP: "192.0.2.7", Reason: "temporary", ExpiresAt: at.Add(time.Hour)}},
	})
	saveLease(t, checkpointEngine(dir, &leaseSteps{wall: at, elapsed: at}, &bootReading{id: leaseBootA, since: time.Hour}))
	boot := func() *Engine {
		return &Engine{statePath: dir, cfg: &FirewallConfig{}, bootClock: (&bootReading{id: leaseBootB, since: time.Minute}).read,
			expiryClock: func() time.Time { return start.Add(elapsed) }}
	}
	if got := seededTimeouts(t, boot()); len(got) != 0 {
		t.Fatalf("without a hold the wall restored %v", got)
	}
	e := boot()
	e.HoldClock(at)
	if !e.ClockHeld() {
		t.Fatal("the clock is not held")
	}
	elapsed = 10 * time.Minute
	if got := seededTimeouts(t, e); got["203.0.113.2"] != 50*time.Minute {
		t.Fatalf("restored while the clock is held = %v, want the 50m left", got)
	}
	e.mu.Lock()
	state := e.loadStateFileAtLocked(e.expiryNow())
	e.mu.Unlock()
	if len(state.Blocked) != 1 || len(state.BlockedNet) != 1 || len(state.Allowed) != 1 {
		t.Fatalf("state while the clock is held = %+v", state)
	}
	if got := e.LeaseNow(); !got.Equal(at.Add(elapsed)) {
		t.Fatalf("held lease = %v, want %v", got, at.Add(elapsed))
	}
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got := e.LeaseNow(); e.ClockHeld() || !got.Equal(start.Add(elapsed)) {
			t.Fatalf("released lease = %v, want the wall clock %v", got, start.Add(elapsed))
		}
		if err := e.ReleaseClock(); err != nil {
			t.Fatal(err)
		}
	}
}

// A corrected clock that is still behind what the held clock reached does
// not take the lease back.
func TestReleasedClockNeverRunsBackward(t *testing.T) {
	start, elapsed := time.Now(), time.Duration(0)
	e := &Engine{statePath: t.TempDir(), cfg: &FirewallConfig{}, expiryClock: func() time.Time { return start.Add(elapsed) }}
	ahead := start.Add(time.Hour).Round(0)
	e.HoldClock(ahead)
	elapsed = time.Minute
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	elapsed = 2 * time.Minute
	if got := e.LeaseNow(); !got.Equal(ahead.Add(elapsed)) {
		t.Fatalf("lease = %v, want %v", got, ahead.Add(elapsed))
	}
}

// heldEngine is an engine with address and range sets, booted down after its
// clock was last saved. The caller moves *elapsed.
func heldEngine(t *testing.T, down time.Duration, rows FirewallState) (e *Engine, saved, start time.Time, elapsed *time.Duration, sent *[]netlink.Message) {
	t.Helper()
	conn, sent := nftConnCapturingRules(t)
	e = newBlockedSetWireTestEngine(t, conn)
	e.setBlockedNet = &nftables.Set{Table: e.table, Name: "blocked_nets", KeyType: nftables.TypeIPAddr, Interval: true}
	start, elapsed = time.Now(), new(time.Duration)
	e.expiryClock = func() time.Time { return start.Add(*elapsed) }
	writeRawFirewallState(t, e, rows)
	return e, start.Add(-down).Round(0), start, elapsed, sent
}

func rowsByTarget(t *testing.T, e *Engine) (map[string]BlockedEntry, map[string]SubnetEntry) {
	t.Helper()
	ips, nets := map[string]BlockedEntry{}, map[string]SubnetEntry{}
	state := readRawFirewallState(t, e)
	for _, row := range state.Blocked {
		ips[row.IP] = row
	}
	for _, row := range state.BlockedNet {
		nets[row.CIDR] = row
	}
	return ips, nets
}

// A block placed while the clock is held lasts its full length after the
// release: the time the host was down is not taken from it.
func TestBlocksPlacedOnAHeldClockKeepTheirLength(t *testing.T) {
	const down = 2 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	e, _, start, elapsed, sent := heldEngine(t, down, FirewallState{
		Blocked: []BlockedEntry{
			{IP: "203.0.113.2", Reason: "lengthened", BlockedAt: saved.Add(-time.Hour), ExpiresAt: saved.Add(30 * time.Minute)},
			{IP: "203.0.113.3", Reason: "untouched", BlockedAt: saved.Add(-time.Hour), ExpiresAt: saved.Add(3 * time.Hour)},
		},
		BlockedNet: []SubnetEntry{
			{CIDR: "198.51.100.0/25", Reason: "automatic", Automatic: true, BlockedAt: saved.Add(-time.Hour), ExpiresAt: saved.Add(90 * time.Minute)},
		},
	})
	e.HoldClock(saved)
	// The lease checkpoint can be ahead of the last saved time.
	e.SetLeaseFloor(saved.Add(20 * time.Second))
	*elapsed = 30 * time.Second
	for _, cidr := range []string{"198.51.100.128/25", "198.51.100.0/25"} {
		if err := e.BlockSubnet(cidr, "operator", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.BlockIPOutcome("203.0.113.9", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockIP("203.0.113.8", "permanent", 0); err != nil {
		t.Fatal(err)
	}
	if out, err := e.LengthenBlockWithFindingID("203.0.113.2", "repeat", "", time.Hour); err != nil || out != BlockOutcomeLive {
		t.Fatalf("lengthened = %v, %v", out, err)
	}
	*elapsed = time.Minute
	*sent = nil
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	now := start.Add(time.Minute).Round(0)
	check := func(when string, e *Engine) {
		t.Helper()
		ips, nets := rowsByTarget(t, e)
		placed := start.Add(30 * time.Second).Round(0)
		for name, row := range map[string]struct{ blocked, expires time.Time }{
			"203.0.113.9":       {ips["203.0.113.9"].BlockedAt, ips["203.0.113.9"].ExpiresAt},
			"198.51.100.128/25": {nets["198.51.100.128/25"].BlockedAt, nets["198.51.100.128/25"].ExpiresAt},
			"198.51.100.0/25":   {nets["198.51.100.0/25"].BlockedAt, nets["198.51.100.0/25"].ExpiresAt},
		} {
			if !row.blocked.Equal(placed) || !row.expires.Equal(placed.Add(time.Hour)) {
				t.Errorf("%s: %s runs from %v to %v, want an hour from %v", when, name, row.blocked, row.expires, placed)
			}
		}
		if row := ips["203.0.113.2"]; !row.BlockedAt.Equal(saved.Add(-time.Hour)) || !row.ExpiresAt.Equal(placed.Add(time.Hour)) {
			t.Errorf("%s: lengthened block = %+v", when, row)
		}
		if row := ips["203.0.113.3"]; !row.BlockedAt.Equal(saved.Add(-time.Hour)) || !row.ExpiresAt.Equal(saved.Add(3*time.Hour)) {
			t.Errorf("%s: a block the hold did not write changed: %+v", when, row)
		}
		if row := ips["203.0.113.8"]; !row.BlockedAt.Equal(placed) || !row.ExpiresAt.IsZero() {
			t.Errorf("%s: permanent block = %+v", when, row)
		}
		for name, row := range ips {
			if row.Held != (HeldStamp{}) {
				t.Errorf("%s: %s is still marked: %+v", when, name, row.Held)
			}
		}
	}
	check("at the release", e)
	if n := e.CleanExpiredSubnets(); n != 0 {
		t.Errorf("the cleanup ended %d ranges", n)
	}
	if !e.IsSubnetBlocked("198.51.100.0/25") || !e.IsSubnetBlocked("198.51.100.128/25") || !e.IsBlocked("203.0.113.9") {
		t.Error("a block placed on the held clock ended with the hold")
	}
	restarted := &Engine{statePath: e.statePath, cfg: &FirewallConfig{}, expiryClock: e.expiryClock}
	want := map[string]time.Duration{
		"203.0.113.2": 59*time.Minute + 30*time.Second, "203.0.113.9": 59*time.Minute + 30*time.Second,
		"203.0.113.3": saved.Add(3 * time.Hour).Sub(now), "203.0.113.8": 0,
	}
	got := seededTimeouts(t, restarted)
	if len(got) != len(want) {
		t.Errorf("restored after a restart = %v, want %v", got, want)
	}
	for ip, left := range want {
		if (got[ip] - left).Abs() > time.Millisecond {
			t.Errorf("%s restored for %v, want %v", ip, got[ip], left)
		}
	}
	// A second release changes nothing.
	*sent = nil
	if err := e.ReleaseClock(); err != nil || len(*sent) != 0 {
		t.Errorf("a second release sent %d messages, %v", len(*sent), err)
	}
	check("after a second release", e)
}

// A block that ended while the host was down is restored during the hold.
// The release takes it out of the kernel, and the ones that remain keep only
// the time their rows have left.
func TestReleasedClockEndsBlocksThatExpiredWhileDown(t *testing.T) {
	const down = 72 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	e, _, _, elapsed, sent := heldEngine(t, down, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.2", Reason: "ended", ExpiresAt: saved.Add(23 * time.Hour)},
		{IP: "203.0.113.3", Reason: "running", ExpiresAt: saved.Add(down + 5*time.Hour)},
	}})
	e.HoldClock(saved)
	if got := seededTimeouts(t, e); len(got) != 2 {
		t.Fatalf("restored during the hold = %v", got)
	}
	*elapsed = time.Minute
	dials := e.conn
	e.conn = nil
	if err := e.ReleaseClock(); err == nil || e.ClockHeld() {
		t.Fatalf("a release whose sets could not be sent = %v, held %v", err, e.ClockHeld())
	}
	e.conn = dials
	*sent = nil
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	if got := setChanges(t, *sent, "blocked_ips"); !slices.Equal(got, []string{"flush", "add"}) {
		t.Fatalf("the release changed the set by %v", got)
	}
	got := retimedTimeouts(t, *sent, "blocked_ips")
	if len(got) != 1 || (got[0]-(5*time.Hour-time.Minute)).Abs() > time.Second {
		t.Fatalf("kernel timeouts after the release = %v, want the 4h59m of the running block", got)
	}
}

// A release that cannot save the moved rows keeps the clock held, so no
// block ends early; the caller tries again.
func TestReleaseWaitsUntilTheRowsAreSaved(t *testing.T) {
	const down = 2 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	e, _, start, elapsed, _ := heldEngine(t, down, FirewallState{})
	e.HoldClock(saved)
	if _, err := e.BlockIPOutcome("203.0.113.9", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	*elapsed = time.Minute
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(string, os.FileMode, any) error { return syscall.ENOSPC }
	if err := e.ReleaseClock(); !errors.Is(err, syscall.ENOSPC) || !e.ClockHeld() || !e.IsBlocked("203.0.113.9") {
		t.Fatalf("failed release = %v, held %v", err, e.ClockHeld())
	}
	writeFirewallStateJSON = write
	if err := e.ReleaseClock(); err != nil || e.ClockHeld() {
		t.Fatalf("retried release = %v, held %v", err, e.ClockHeld())
	}
	if ips, _ := rowsByTarget(t, e); !ips["203.0.113.9"].ExpiresAt.Equal(start.Add(time.Hour).Round(0)) {
		t.Fatalf("row = %+v", ips["203.0.113.9"])
	}
}

// A daemon that stops during the hold, and a rollback to rows saved during
// it, leave rows no release moved. They get their length from now; the
// engine moves them before anything reads their expiry, and only once.
func TestRowsLeftByAnEarlierHoldAreSettled(t *testing.T) {
	saved := time.Now().Add(-2 * time.Hour).Round(0)
	e, _, start, elapsed, _ := heldEngine(t, 2*time.Hour, FirewallState{})
	e.HoldClock(saved)
	*elapsed = 30 * time.Second
	if err := e.BlockSubnet("198.51.100.0/24", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.BlockIPOutcome("203.0.113.9", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.SettleHeldRows(); err != nil {
		t.Fatal(err)
	}
	if ips, _ := rowsByTarget(t, e); ips["203.0.113.9"].Held == (HeldStamp{}) {
		t.Fatal("rows were settled while the clock is held")
	}
	*elapsed = time.Hour
	next := &Engine{statePath: e.statePath, cfg: &FirewallConfig{}, expiryClock: e.expiryClock}
	for range 2 {
		if err := next.SettleHeldRows(); err != nil {
			t.Fatal(err)
		}
		*elapsed += time.Minute
	}
	ips, nets := rowsByTarget(t, next)
	want := start.Add(2 * time.Hour).Round(0)
	if row := ips["203.0.113.9"]; !row.ExpiresAt.Equal(want) || row.Held != (HeldStamp{}) {
		t.Errorf("address = %+v, want until %v", row, want)
	}
	if row := nets["198.51.100.0/24"]; !row.ExpiresAt.Equal(want) || row.Held != (HeldStamp{}) {
		t.Errorf("range = %+v, want until %v", row, want)
	}
}

// Admission dates its blocks on the engine's clock, and its rows must keep
// the ledger's expiry: no batch may run on a held clock.
func TestHeldClockRefusesAdmissionBatches(t *testing.T) {
	e, saved, _, _, sent := heldEngine(t, 2*time.Hour, FirewallState{})
	e.HoldClock(saved)
	*sent = nil
	if err := e.ProbeBlockState(); !errors.Is(err, ErrClockHeld) || len(*sent) != 0 {
		t.Fatalf("probe on a held clock = %v, %d messages", err, len(*sent))
	}
}

// Undoing an unblock made during the hold gives the block back the end it
// would have had, not one short of the time the host was down.
func TestUndoAfterReleaseRestoresTheWholeBlock(t *testing.T) {
	const down = 2 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	e, _, start, elapsed, _ := heldEngine(t, down, FirewallState{})
	e.HoldClock(saved)
	if _, err := e.BlockIPOutcome("203.0.113.9", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	*elapsed = time.Minute
	prior, err := e.UnblockIPForUndo("203.0.113.9")
	if err != nil || prior == nil {
		t.Fatalf("unblocked = %+v, %v", prior, err)
	}
	if err = e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	*elapsed = 10 * time.Minute
	if err = e.RestoreBlockIfUnchanged("203.0.113.9", nil, prior); err != nil {
		t.Fatal(err)
	}
	ips, _ := rowsByTarget(t, e)
	if row := ips["203.0.113.9"]; !row.ExpiresAt.Equal(start.Add(time.Hour).Round(0)) || row.Held != (HeldStamp{}) {
		t.Fatalf("restored = %+v, want until %v", row, start.Add(time.Hour))
	}
}

// A block placed on the held clock is listed: its expiry reads as long past
// in system time, but it is enforced.
func TestLoadStateListsBlocksPlacedOnAHeldClock(t *testing.T) {
	const down = 2 * time.Hour
	saved := time.Now().Add(-down).Round(0)
	e, _, _, _, _ := heldEngine(t, down, FirewallState{})
	dir := t.TempDir()
	e.statePath = filepath.Join(dir, "firewall")
	if err := os.Mkdir(e.statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	e.HoldClock(saved)
	if err := e.BlockSubnet("198.51.100.0/24", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.BlockIPOutcome("203.0.113.9", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(dir)
	if err != nil || len(state.Blocked) != 1 || len(state.BlockedNet) != 1 {
		t.Fatalf("listed = %+v, %v", state, err)
	}
}

// Interval and allow sets have no kernel timer. Rebuild them with the
// addresses on release, before the next periodic cleanup.
func TestClockReleaseReconcilesUntimedSets(t *testing.T) {
	saved := time.Now().Add(-2 * time.Hour)
	e, _, _, _, sent := heldEngine(t, 2*time.Hour, FirewallState{
		BlockedNet: []SubnetEntry{
			{CIDR: "198.51.100.0/24", ExpiresAt: saved.Add(time.Hour)},
			{CIDR: "2001:db8::/48", ExpiresAt: saved.Add(time.Hour), ActionID: "act_expired"},
			{CIDR: "2001:db8:1::/48"},
		},
		Allowed: []AllowedEntry{
			{IP: "192.0.2.1", ExpiresAt: saved.Add(time.Hour)},
			{IP: "2001:db8::1", ExpiresAt: saved.Add(time.Hour)},
			{IP: "192.0.2.2"},
		},
	})
	e.cfg.IPv6 = true
	e.setBlockedNet6 = &nftables.Set{Table: e.table, Name: "blocked_nets6", KeyType: nftables.TypeIP6Addr, Interval: true}
	e.setAllowed = &nftables.Set{Table: e.table, Name: "allowed_ips", KeyType: nftables.TypeIPAddr}
	e.setAllowed6 = &nftables.Set{Table: e.table, Name: "allowed_ips6", KeyType: nftables.TypeIP6Addr}
	e.HoldClock(saved)
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	for set, count := range map[string]int{"blocked_nets": 0, "blocked_nets6": 2, "allowed_ips": 1, "allowed_ips6": 0} {
		want := []string{"flush"}
		if count > 0 {
			want = append(want, "add")
		}
		if got := setChanges(t, *sent, set); !slices.Equal(got, want) || len(newSetElemTimeouts(t, *sent, set)) != count {
			t.Errorf("%s changes %v, want %v with %d elements", set, got, want, count)
		}
	}
}

// Even if synchronisation returns to the saved time exactly, the held
// snapshot no longer describes the released block.
func TestClockReleaseInvalidatesUndoWithoutAJump(t *testing.T) {
	e, _, start, _, _ := heldEngine(t, time.Hour, FirewallState{})
	e.HoldClock(start)
	before, after, err := e.BlockIPForUndo("192.0.2.1", "operator", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	if err = e.RestoreBlockIfUnchanged("192.0.2.1", after, before); !errors.Is(err, ErrBlockChanged) {
		t.Fatalf("undo after release = %v, want block changed", err)
	}
}

// A restart after a backward step must use the released lease, even if
// admission has not yet written a tick.
func TestClockReleaseCheckpointsMovedLease(t *testing.T) {
	e, saved, start, elapsed, _ := heldEngine(t, 2*time.Hour, FirewallState{})
	boot := &bootReading{id: leaseBootB, since: time.Minute}
	e.SetBootClock(boot.read)
	e.HoldClock(saved)
	if err := e.BlockIP("192.0.2.1", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	*elapsed = time.Minute
	boot.since += time.Minute
	if err := e.ReleaseClock(); err != nil {
		t.Fatal(err)
	}
	boot.since += time.Minute
	restarted := checkpointEngine(e.statePath, &leaseSteps{wall: start.Add(-time.Hour), elapsed: start}, boot)
	if got := seededTimeouts(t, restarted)["192.0.2.1"]; got != 58*time.Minute {
		t.Fatalf("lease after restart = %v, want 58m", got)
	}
}

// A crash between writing a moved deadline and saving its new clock
// would let a restart grant the jump on top of the original lifetime.
func TestClockReleaseKeepsRowsHeldOnCheckpointFailure(t *testing.T) {
	e, saved, _, _, sent := heldEngine(t, 2*time.Hour, FirewallState{})
	e.HoldClock(saved)
	if err := e.BlockIP("192.0.2.1", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	before, _ := rowsByTarget(t, e)
	e.SetBootClock(func() (string, time.Duration, error) { return "", 0, syscall.EIO })
	*sent = nil
	if err := e.ReleaseClock(); !errors.Is(err, syscall.EIO) {
		t.Fatalf("release = %v, want checkpoint failure", err)
	}
	after, _ := rowsByTarget(t, e)
	if !e.ClockHeld() || !SameBlockedEntry(before["192.0.2.1"], after["192.0.2.1"]) || len(*sent) != 0 {
		t.Fatalf("release published deadlines without the checkpoint, held = %v", e.ClockHeld())
	}
	e.SetBootClock((&bootReading{id: leaseBootB, since: time.Minute}).read)
	if err := e.ReleaseClock(); err != nil || e.ClockHeld() {
		t.Fatalf("retry = %v, held = %v", err, e.ClockHeld())
	}
}

func TestClockSettlementRetriesTheExistingCheckpoint(t *testing.T) {
	e, saved, start, _, _ := heldEngine(t, 2*time.Hour, FirewallState{})
	e.HoldClock(saved)
	if err := e.BlockIP("192.0.2.1", "operator", time.Hour); err != nil {
		t.Fatal(err)
	}
	floor := start.Add(time.Hour).Round(0)
	boot := &bootReading{id: leaseBootB, since: time.Minute}
	saveLease(t, checkpointEngine(e.statePath, &leaseSteps{wall: floor, elapsed: start}, boot))
	next := checkpointEngine(e.statePath, &leaseSteps{wall: start, elapsed: start}, boot)
	first := true
	next.SetBootClock(func() (string, time.Duration, error) {
		if first {
			first = false
			return "", 0, syscall.EIO
		}
		return boot.read()
	})
	if err := next.SettleHeldRows(); !errors.Is(err, syscall.EIO) {
		t.Fatalf("settled without reading the existing lease: %v", err)
	}
	if err := next.SettleHeldRows(); err != nil {
		t.Fatal(err)
	}
	rows, _ := rowsByTarget(t, next)
	if got := rows["192.0.2.1"]; !got.ExpiresAt.Equal(floor.Add(time.Hour)) || !got.Held.At.IsZero() {
		t.Fatalf("row after retry = %+v, want expiry one hour after %v", got, floor)
	}
}

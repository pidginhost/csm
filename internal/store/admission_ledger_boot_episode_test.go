package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// blockedOnce is a live ledger whose attacker at 192.0.2.10 has a verified
// block until expiry.
func blockedOnce(t *testing.T, ttl time.Duration) (*ledgerFixture, admission.CandidateID, time.Time) {
	t.Helper()
	f := liveLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	expiry := f.wall.Add(ttl)
	f.finishArrival(first, expiry, admission.DispositionApplied)
	f.ackAll()
	return f, first, expiry
}

// reboot restarts the daemon on a new boot at wall. It reports the tick.
func (f *ledgerFixture) reboot(wall time.Time, since time.Duration) admission.ClockTick {
	f.t.Helper()
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		f.t.Fatal(err)
	}
	return f.bootTick(wall, since)
}

func (f *ledgerFixture) bootTick(wall time.Time, since time.Duration) admission.ClockTick {
	f.t.Helper()
	f.wall, f.since = wall, since
	tick, err := f.l.Tick(admission.ClockReading{Wall: wall, BootID: ledgerRebootID, SinceBoot: since})
	if err != nil {
		f.t.Fatal(err)
	}
	return tick
}

func (f *ledgerFixture) wantNewBlock(what string, first admission.CandidateID, cursor string) {
	f.t.Helper()
	got := f.arrive(f.arrival(evidenceSpec{cursor: cursor}))[0]
	if got.Err != nil || !got.Created || f.candidateOf(got.Candidate).Key.Episode == f.candidateOf(first).Key.Episode {
		f.t.Fatalf("%s: %+v, want a new episode's block", what, got)
	}
	charges := len(f.charges())
	f.finishArrival(got.Candidate, f.wall.Add(time.Hour), admission.DispositionApplied)
	if n := len(f.charges()); n != charges+1 {
		f.t.Fatalf("%s: %d charges after the new block, want %d", what, n, charges+1)
	}
}

// A block that expired while the host was down protects nobody. The next
// attack is a new episode with a block of its own, charged as usual.
func TestRebootEndsABlockThatExpiredDuringDowntime(t *testing.T) {
	f, first, expiry := blockedOnce(t, 20*time.Minute)
	if tick := f.reboot(expiry.Add(time.Hour), time.Minute); tick.Degraded {
		t.Fatalf("tick = %+v", tick)
	}
	f.begin()
	f.wantNewBlock("after downtime", first, "offset=2")
}

// A boot that starts behind the saved time proves nothing. The block ends
// once the clock is right, also when the daemon restarted meanwhile.
func TestRebootBehindEndsTheBlockOnceTheClockIsRight(t *testing.T) {
	for _, restart := range []bool{false, true} {
		f, first, expiry := blockedOnce(t, 20*time.Minute)
		if tick := f.reboot(ledgerT0.Add(-24*time.Hour), time.Minute); !tick.Degraded {
			t.Fatalf("tick = %+v", tick)
		}
		f.begin()
		right := expiry.Add(time.Hour)
		var tick admission.ClockTick
		if restart {
			tick = f.reboot(right, 3*time.Minute)
			f.begin()
		} else {
			tick = f.bootTick(right, 3*time.Minute)
		}
		if tick.Degraded {
			t.Fatalf("restart %v: corrected tick = %+v", restart, tick)
		}
		f.wantNewBlock("after the correction", first, "offset=2")
	}
}

// A block still running at boot keeps the time it has left on elapsed time:
// a forward step on the new boot ends it no earlier.
func TestRebootKeepsARunningBlocksRemainingTime(t *testing.T) {
	f, first, expiry := blockedOnce(t, time.Hour)
	f.reboot(expiry.Add(-20*time.Minute), time.Minute)
	f.begin()
	wantLedgerReason(t, "while the block runs", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonExistingEffect)
	// The step alone, then ten of the twenty minutes left.
	if tick := f.bootTick(expiry.Add(5*time.Hour), 2*time.Minute); !tick.Degraded {
		t.Fatalf("forward step = %+v", tick)
	}
	f.bootTick(f.wall.Add(10*time.Minute), 12*time.Minute)
	wantLedgerReason(t, "after a forward step", f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0].Err, admission.ReasonExistingEffect)
	if row, _ := f.episodeAt("192.0.2.10"); row.EndElapsed != 20*time.Minute {
		t.Fatalf("elapsed end = %v, want the 20m left at boot", row.EndElapsed)
	}
	f.bootTick(f.wall.Add(10*time.Minute), 22*time.Minute)
	f.wantNewBlock("after the time it had left", first, "offset=4")
}

// A reboot changes only the row of the block that expired, in the clock's
// transaction, and the ledger still proves itself afterwards.
func TestRebootMovesOnlyExpiredBlocks(t *testing.T) {
	f, _, expiry := blockedOnce(t, 20*time.Minute)
	other := f.arrive(f.arrival(evidenceSpec{cursor: "other", target: "192.0.2.11"}))[0]
	if other.Err != nil {
		t.Fatal(other.Err)
	}
	f.finishArrival(other.Candidate, f.wall.Add(3*time.Hour), admission.DispositionApplied)
	f.ackAll()
	f.reboot(expiry.Add(40*time.Minute), time.Minute)
	if row, _ := f.episodeAt("192.0.2.10"); row.EndElapsed > f.ceilingState().Elapsed {
		t.Fatalf("expired block's episode still runs: %+v", row)
	}
	if row, _ := f.episodeAt("192.0.2.11"); row.EndElapsed != f.ceilingState().Elapsed+2*time.Hour {
		t.Fatalf("running block's episode = %+v, want two hours left", row)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatal(err)
	}
}

// The wall end alone is not enough: while the block's record remains, which
// the engine's lead keeps past that end, the episode answers.
func TestRebootKeepsTheEpisodeWhileItsEffectRemains(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	_, a, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.FinishOnLease(a.Attempt.ID, admission.DispositionApplied, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	row, _ := f.episodeAt("192.0.2.10")
	f.reboot(row.Verified.Add(time.Minute), time.Minute)
	f.begin()
	if _, found := f.effectOf(a); !found {
		t.Fatal("setup: the block's record is gone")
	}
	wantLedgerReason(t, "while the record remains", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonExistingEffect)
	f.bootTick(f.wall.Add(29*time.Minute), 30*time.Minute)
	if _, found := f.effectOf(a); found {
		t.Fatal("setup: the block's record remains")
	}
	f.wantNewBlock("once the record is gone", first, "offset=3")
}

package admissionowner

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/store"
)

const testNextBoot = "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"

func savedMark(t *testing.T, f *ownerFixture) time.Time {
	t.Helper()
	c, err := store.ReadAdmissionClock(f.db)
	if err != nil {
		t.Fatal(err)
	}
	return c.Now()
}

// A clock that starts a boot far ahead and is then corrected leaves no mark
// behind: the owner waits for time synchronisation, however often it is
// restarted meanwhile, and then admits at the corrected time.
func TestOwnerWaitsForAFarAheadClock(t *testing.T) {
	f := newOwnerFixture(t)
	o := f.start(f.options())
	o.Stop()
	mark := f.host.wall
	var synced atomic.Bool
	opts := f.options()
	opts.TickEvery = time.Millisecond
	opts.ClockSynchronized = synced.Load
	var trusted atomic.Int32
	opts.ClockTrusted = func() { trusted.Add(1) }
	sink := &noticeSink{}
	opts.Deliver = sink.deliver
	f.host.set(func(h *fakeHost) { h.boot, h.since, h.wall = testNextBoot, 20*time.Second, mark.Add(40*24*time.Hour) })
	for range 2 {
		o = f.start(opts)
		st := o.Status()
		if !st.Owner.ClockHeld || st.Owner.ClockWaitSeconds != 280 || st.Ingress == nil || st.Ingress.Admitting {
			t.Fatalf("status while the clock is ahead: %+v ingress %+v", st.Owner, st.Ingress)
		}
		o.notices.cycle()
		o.Stop()
	}
	if got := savedMark(t, f); !got.Equal(mark) {
		t.Fatalf("the far-ahead reading was saved: %v, want %v", got, mark)
	}
	if trusted.Load() != 0 {
		t.Fatal("a held clock was reported as trusted")
	}
	if sink.count() != 0 {
		t.Fatalf("the bounded wait was announced as a stop: %+v", sink.last())
	}
	o = f.start(opts)
	f.host.set(func(h *fakeHost) { h.wall, h.since = mark.Add(3*time.Hour), 40*time.Second })
	synced.Store(true)
	eventually(t, "the corrected clock to be read", func() bool { return o.Status().Owner.Error == "" })
	if st := o.Status(); st.Owner.ClockHeld || st.Owner.ClockWaitSeconds != 0 || st.Owner.ClockDegraded || !st.Ingress.Admitting {
		t.Fatalf("status after the correction: %+v", st.Owner)
	}
	if got := savedMark(t, f); !got.Equal(mark.Add(3 * time.Hour)) {
		t.Fatalf("mark = %v, want the corrected time", got)
	}
	if n := trusted.Load(); n != 1 {
		t.Fatalf("the trusted clock was reported %d times, want once", n)
	}
}

// The hold covers only a new boot's reading far ahead of the mark, ends at
// a bounded time since boot, and uses a reading taken after the
// synchronisation it was told of.
func TestTrustedReading(t *testing.T) {
	at := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	saved, _, err := (admission.Clock{}).Advance(admission.ClockReading{Wall: at, BootID: testBoot, SinceBoot: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	yes, no := func() bool { return true }, func() bool { return false }
	for _, tc := range []struct {
		name  string
		saved admission.Clock
		boot  string
		since time.Duration
		ahead time.Duration
		sync  func() bool
		wait  time.Duration
		reads int
	}{
		{"far ahead", saved, testNextBoot, time.Minute, time.Hour, no, 4 * time.Minute, 1},
		{"no way to ask", saved, testNextBoot, time.Minute, time.Hour, nil, 4 * time.Minute, 1},
		{"synchronised", saved, testNextBoot, time.Minute, time.Hour, yes, 0, 2},
		{"bounded wait over", saved, testNextBoot, 5 * time.Minute, time.Hour, no, 0, 1},
		{"short reboot", saved, testNextBoot, time.Minute, 10 * time.Minute, no, 0, 1},
		{"behind", saved, testNextBoot, time.Minute, -time.Hour, no, 0, 1},
		{"same boot", saved, testBoot, time.Minute, time.Hour, no, 0, 1},
		{"nothing saved", admission.Clock{}, testNextBoot, time.Minute, time.Hour, no, 0, 1},
	} {
		reads := 0
		r, err := TrustedReading(tc.saved, func() (admission.ClockReading, error) {
			reads++
			return admission.ClockReading{Wall: at.Add(tc.ahead), BootID: tc.boot, SinceBoot: tc.since + time.Duration(reads-1)}, nil
		}, tc.sync)
		var held *ClockHeld
		if tc.wait == 0 {
			if err != nil || r.SinceBoot != tc.since+time.Duration(tc.reads-1) {
				t.Errorf("%s: %+v, %v", tc.name, r, err)
			}
		} else if !errors.As(err, &held) || held.Wait != tc.wait || !strings.Contains(err.Error(), "1h0m0s ahead") {
			t.Errorf("%s: err = %v, want a hold of %v", tc.name, err, tc.wait)
		}
		if reads != tc.reads {
			t.Errorf("%s: %d reads, want %d", tc.name, reads, tc.reads)
		}
	}
	broken := errors.New("no clock")
	if _, err := TrustedReading(saved, func() (admission.ClockReading, error) { return admission.ClockReading{}, broken }, yes); !errors.Is(err, broken) {
		t.Errorf("read error = %v", err)
	}
}

// Status says how long blocks still wait while the clock is behind its mark.
func TestOwnerReportsHowFarTheClockIsBehind(t *testing.T) {
	f := newOwnerFixture(t)
	o := f.start(f.options())
	f.host.set(func(h *fakeHost) { h.wall, h.since = h.wall.Add(-90*time.Minute), h.since+time.Minute })
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	if st := o.status().Owner; !st.ClockDegraded || st.ClockHeld || st.ClockWaitSeconds != 90*60 {
		t.Fatalf("status = %+v, want a wait of 90 minutes", st)
	}
	f.host.set(func(h *fakeHost) { h.wall, h.since = h.wall.Add(2*time.Hour), h.since+2*time.Hour })
	for range 2 {
		if err := o.do(o.tick); err != nil {
			t.Fatal(err)
		}
		f.host.advance(time.Second)
	}
	if st := o.status().Owner; st.ClockDegraded || st.ClockWaitSeconds != 0 {
		t.Fatalf("status = %+v, want no wait", st)
	}
}

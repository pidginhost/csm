package admissionowner

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// A periodic scan submits its blocks in one burst. The owner must drain
// it before its drain timer, or a burst past the transfer space pushes
// held work out as queue overflow.
func TestOwnerDrainsBurstBeforeDrainTimer(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	opts := respondOptions(f)
	opts.Caps = func() admission.Caps { return admission.Caps{IPv6: true} }
	o := f.start(opts) // every timer, the drain included, is an hour away
	burst := admission.IngressPositions + admission.IngressPositions/2
	for i := range burst {
		addr := fmt.Sprintf("2001:db8::%x", i+1)
		finding := sshFinding(f.host.now(), addr, alert.High)
		finding.SourceIP = addr
		e, err := mintFinding(o, finding)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Respond(admission.KindBlockIP, targetOf(e), e, 0); err != nil {
			t.Fatal(err)
		}
		// A scan does work for every finding it hands over; let the owner
		// run between submissions as it does on a host.
		if (i+1)%(admission.IngressPositions/2) == 0 {
			eventually(t, "burst drained before the drain timer", func() bool {
				return len(queuedCandidates(t, o)) == i+1
			})
		}
	}
	key := admission.CountKey{Event: admission.EventEnded, Reason: admission.ReasonQueueOverflow, Class: admission.ClassC2, Severity: admission.SeverityHigh}
	if n := o.ingress.Stats().Counters.Count(key); n != 0 {
		t.Fatalf("burst displaced %d held submissions", n)
	}
	if got := len(queuedCandidates(t, o)); got != burst {
		t.Fatalf("queued %d of a %d burst", got, burst)
	}
}

func TestPressureDrainDuringStopKeepsBlocksForRestart(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	entered := make(chan struct{})
	var pause atomic.Bool
	var o *Owner
	opts.Clock = func() (admission.ClockReading, error) {
		if pause.Swap(false) {
			close(entered)
			<-o.summaryCtx.Done()
		}
		return f.host.clock()
	}
	o = f.start(opts)
	pause.Store(true)
	const count = admission.IngressPositions / 2
	for i := range count {
		submitTo(t, o, p, fmt.Sprintf("192.0.2.%d", i+1), f.host.now())
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("pressure did not start a drain")
	}
	o.Stop()
	if checked, applied := blocks.calls(); len(checked) != 0 || len(applied) != 0 {
		t.Errorf("shutdown started %d firewall checks and %d applies", len(checked), len(applied))
	}
	restarted := f.start(opts)
	if got := len(queuedCandidates(t, restarted)); got != count {
		t.Errorf("restart retained %d of %d accepted blocks", got, count)
	}
}

func TestFailedDrainWaitsForTimerAfterPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := withTestRegistry(t)
		fail, _ := withFailingDrains(t)
		f := newOwnerFixture(t)
		opts := f.options()
		opts.DrainEvery = time.Second
		const count = admission.IngressPositions / 2
		var o *Owner
		var fill atomic.Bool
		opts.Clock = func() (admission.ClockReading, error) {
			// More arrivals wake the owner while its timer drains the first.
			if fill.Swap(false) {
				for i := range count {
					addr := fmt.Sprintf("192.0.2.%d", i+1)
					if err := submitObservationError(o, p, addr, "burst", f.host.now()); err != nil {
						t.Error(err)
					}
				}
			}
			return f.host.clock()
		}
		o = f.start(opts)
		submitTo(t, o, p, "192.0.2.200", f.host.now())
		fill.Store(true)
		fail.Store(true)
		reads := f.host.clockReads()
		time.Sleep(opts.DrainEvery)
		synctest.Wait()
		if got := f.host.clockReads() - reads; got != 1 {
			t.Errorf("failed drain read the clock %d times before its next timer", got)
		}
		if o.ingress.Health().Admitting || o.ingress.Len() != count+1 {
			t.Fatal("failed drain lost the held group or reopened admission")
		}
		fail.Store(false)
		time.Sleep(opts.DrainEvery)
		synctest.Wait()
		if !o.ingress.Health().Admitting || len(queuedCandidates(t, o)) != count+1 {
			t.Fatal("the next drain timer did not recover the held group")
		}
	})
}

// holdOwner keeps the owner goroutine busy until release, as a long turn
// does on a host: held work then waits whatever wakes the owner.
func holdOwner(t testing.TB, o *Owner) (release func()) {
	t.Helper()
	entered, done, errc := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		errc <- o.do(func() error {
			close(entered)
			<-done
			return nil
		})
	}()
	<-entered
	var once sync.Once
	release = func() {
		once.Do(func() {
			close(done)
			if err := <-errc; err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(release)
	return release
}

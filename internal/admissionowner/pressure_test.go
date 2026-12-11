package admissionowner

import (
	"fmt"
	"sync"
	"testing"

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
		e, err := o.Mint(finding)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Respond(admission.KindBlockIP, targetOf(e), e, 0); err != nil {
			t.Fatal(err)
		}
		// A scan does work for every finding it hands over; let the owner
		// run between submissions as it does on a host.
		if (i+1)%(admission.IngressPositions/2) == 0 {
			eventually(t, "burst drained before the drain timer", func() bool { return o.ingress.Len() == 0 })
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

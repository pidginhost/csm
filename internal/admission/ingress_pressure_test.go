package admission

import "testing"

// A scan hands over its whole burst within a second, faster than the
// owner's drain timer. Submit wakes the owner once half of a partition's
// transfer space is held, so the burst drains while it is still arriving.
func TestIngressSignalsPressureAtHalfTransferSpace(t *testing.T) {
	f := newIngressFixture(t)
	f.publish()
	woken := func() bool {
		select {
		case <-f.in.Pressure():
			return true
		default:
			return false
		}
	}
	submit := func(n int) {
		t.Helper()
		for range n {
			if err := f.in.Submit(f.sub(subSpec{})); err != nil {
				t.Fatal(err)
			}
		}
	}
	submit(IngressPositions/2 - 1)
	if woken() {
		t.Fatal("owner woken below half the transfer space")
	}
	// Later submissions keep signalling without blocking the producer.
	submit(3)
	if !woken() {
		t.Fatal("half the transfer space held without waking the owner")
	}
	if woken() {
		t.Fatal("one wake must cover the submissions before it")
	}
	f.in.Complete(f.in.Take(QueueCapacity), f.rev+1, nil)
	f.publish()
	submit(IngressPositions/2 - 1)
	if woken() {
		t.Fatal("drained work still counted as held")
	}
	submit(1)
	if !woken() {
		t.Fatal("a second burst did not wake the owner")
	}
}

// Taken items are already being drained; only the work still waiting
// for a drain counts toward the wake.
func TestIngressPressureIgnoresTakenItems(t *testing.T) {
	f := newIngressFixture(t)
	f.publish()
	for range IngressPositions/2 - 1 {
		if err := f.in.Submit(f.sub(subSpec{})); err != nil {
			t.Fatal(err)
		}
	}
	taken := f.in.Take(QueueCapacity)
	if err := f.in.Submit(f.sub(subSpec{})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.in.Pressure():
		t.Fatal("items under drain woke the owner again")
	default:
	}
	f.in.Release(taken)
}

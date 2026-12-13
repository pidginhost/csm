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
	submit := func(n int, spec subSpec) {
		t.Helper()
		for range n {
			if err := f.in.Submit(f.sub(spec)); err != nil {
				t.Fatal(err)
			}
		}
	}
	reserved := subSpec{p: f.tp.mail, check: "mail_takeover", sev: SeverityCritical, owner: testInventory(t).Resolve(Claim{ClaimAccount, "alice"})}
	submit(IngressPositions/2-1, subSpec{})
	submit(IngressPositions/2-1, reserved)
	if woken() {
		t.Fatal("owner woken with both partitions below half full")
	}
	submit(1, reserved)
	if !woken() {
		t.Fatal("reserved partition half full without waking the owner")
	}
	// Later submissions keep signalling without blocking the producer.
	submit(3, subSpec{})
	if !woken() {
		t.Fatal("general partition did not wake the owner")
	}
	if woken() {
		t.Fatal("one wake must cover the submissions before it")
	}
	f.in.Complete(f.in.Take(QueueCapacity), f.rev+1, nil)
	f.publish()
	submit(IngressPositions/2-1, subSpec{})
	if woken() {
		t.Fatal("drained work still counted as held")
	}
	submit(1, subSpec{})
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

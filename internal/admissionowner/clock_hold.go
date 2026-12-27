package admissionowner

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

const (
	// clockFarAhead is how far a new boot's first reading may pass the saved
	// mark unquestioned. An ordinary reboot is shorter, and a clock wrong by
	// less stops blocks for no longer than this.
	clockFarAhead = 10 * time.Minute
	// clockHoldLimit is the time since boot after which a host that never
	// synchronises its clock is believed. A restart cannot extend it.
	clockHoldLimit = 5 * time.Minute
)

// ClockHeld says a new boot's clock is too far ahead of the saved mark to be
// saved before it is synchronised, and for how long at most.
type ClockHeld struct{ Ahead, Wait time.Duration }

func (e *ClockHeld) Error() string {
	return fmt.Sprintf("the system clock is %s ahead of the last saved time and not synchronised since boot; waiting up to %s for it",
		e.Ahead.Round(time.Second), e.Wait.Round(time.Second))
}

// TrustedReading reads the host clocks and refuses with ClockHeld a reading
// the saved clock cannot trust yet: the mark never goes back by itself, so a
// clock that is wrong only until it is synchronised must not raise it.
func TrustedReading(saved admission.Clock, read func() (admission.ClockReading, error), synchronized func() bool) (admission.ClockReading, error) {
	r, err := read()
	if err != nil {
		return r, err
	}
	ahead := saved.NewBootAhead(r)
	if ahead <= clockFarAhead || r.SinceBoot >= clockHoldLimit {
		return r, nil
	}
	if synchronized == nil || !synchronized() {
		return r, &ClockHeld{Ahead: ahead, Wait: clockHoldLimit - r.SinceBoot}
	}
	// The correction may have come between the reading and the answer.
	return read()
}

// ClockSynchronized reports whether the kernel counts the host's clock as
// synchronised, whichever daemon does it. timedatectl answers inside the
// service's sandbox, which refuses adjtimex. No answer is no.
func ClockSynchronized() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

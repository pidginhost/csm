package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// An outage fails every login whatever the password. Once the backend is back,
// one wrong password must not complete a block that the outage prepared.
func TestOutageFailuresDoNotBlockAfterRecovery(t *testing.T) {
	type tracker interface {
		Record(ip, account string) []alert.Finding
		SetBackendDownCheck(func() bool)
	}
	for proto, build := range map[string]func(*testing.T, *staticClock) tracker{
		"mail": func(t *testing.T, clock *staticClock) tracker { return newTestMailTracker(t, clock) },
		"smtp": func(t *testing.T, clock *staticClock) tracker { return newTestTracker(t, clock) },
	} {
		t.Run(proto, func(t *testing.T) {
			clock := &staticClock{t: standingBase}
			tr := build(t, clock)
			down := false
			tr.SetBackendDownCheck(func() bool { return down })
			client := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
			// The outage begins a while before it is detected.
			tr.Record(client(1), "user1@example.com")
			down = true
			for i := range 12 {
				for range 20 {
					tr.Record(client(i+1), fmt.Sprintf("user%d@example.com", i+1))
				}
			}
			down = false
			clock.advance(time.Second)
			for i := range 7 { // one below the subnet limit of 8
				if out := tr.Record(client(i+1), fmt.Sprintf("user%d@example.com", i+1)); len(out) != 0 {
					t.Fatalf("one wrong password of client %d after the outage: %+v", i+1, out)
				}
			}
			var out []alert.Finding
			for range 4 {
				out = append(out, tr.Record(client(1), "user1@example.com")...)
			}
			if findCheck(out, proto+"_bruteforce") == nil {
				t.Errorf("five failures after the outage: %+v, want a block", out)
			}
			if out = tr.Record(client(8), "user8@example.com"); findCheck(out, proto+"_subnet_spray") == nil {
				t.Errorf("eight addresses failing after the outage: %+v, want a subnet block", out)
			}
		})
	}
}

func TestOutageFailuresDoNotCountTowardTheCap(t *testing.T) {
	for name, establish := range map[string]func(*mailAuthTracker, *staticClock){
		"good source": func(tr *mailAuthTracker, clock *staticClock) { establishGoodSource(tr, clock, capIP, capOwn) },
		"standing":    func(tr *mailAuthTracker, clock *staticClock) { establishOfficeStanding(tr, clock, capIP, capOwn) },
	} {
		t.Run(name, func(t *testing.T) {
			clock := &staticClock{t: standingBase}
			tr, _ := newStandingMailTracker(t, clock)
			establish(tr, clock)
			down := true
			tr.SetBackendDownCheck(func() bool { return down })
			for range 60 {
				tr.Record(capIP, capOwn)
			}
			down = false
			clock.advance(time.Second)
			for i := range 50 {
				if out := tr.Record(capIP, capOwn); findCheck(out, "mail_bruteforce") != nil {
					t.Fatalf("failure %d after the outage: %+v, want no block", i+1, out)
				}
			}
			if out := tr.Record(capIP, capOwn); findCheck(out, "mail_bruteforce") == nil {
				t.Fatalf("51st failure after the outage: %+v, want a block", out)
			}
		})
	}
}

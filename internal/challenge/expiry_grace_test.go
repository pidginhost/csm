package challenge

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestChallengeGraceUsesTimeoutNotSweepTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ip = "203.0.113.61"
		l, _ := newPassList(t)
		l.Add(ip, "initial", time.Minute)
		if !l.MarkPassed(ip) {
			t.Fatal("missing initial pass")
		}
		time.Sleep(passEscalationGrace - 30*time.Minute - 15*time.Second)
		l.Add(ip, "second", 30*time.Minute)
		time.Sleep(31 * time.Minute)
		if got := l.ExpiredEntries(); len(got) != 0 || l.Contains(ip) {
			t.Fatalf("expired inside grace, swept after grace: %+v, want removal without escalation", got)
		}
	})
}

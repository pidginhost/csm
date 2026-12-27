package daemon

import (
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

// Every job runs when its own interval has passed. A shared ticker skipped a
// whole interval when one check came a moment after the last one had been
// late, and only looked at the longer job on the shorter one's ticks.
func TestPeriodicJobsRunOnTheirOwnInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var rules, forge []time.Duration
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			runPeriodic(stop, []periodicJob{
				{24 * time.Hour, func() {
					rules = append(rules, time.Since(start))
					if len(rules) == 2 {
						time.Sleep(25 * time.Hour) // the next check is late
					}
				}},
				{30 * time.Hour, func() { forge = append(forge, time.Since(start)) }},
			})
		}()
		time.Sleep(100 * time.Hour)
		close(stop)
		<-done

		hours := func(h ...time.Duration) []time.Duration {
			for i := range h {
				h[i] *= time.Hour
			}
			return h
		}
		if want := hours(0, 24, 49, 73, 97); !reflect.DeepEqual(rules, want) {
			t.Errorf("rule updates at %v, want %v", rules, want)
		}
		if want := hours(0, 49, 79); !reflect.DeepEqual(forge, want) {
			t.Errorf("Forge updates at %v, want %v", forge, want)
		}
	})
}

package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// Every 60-minute window counts, as in realtime.
func TestScanRetroJudgesEveryWindow(t *testing.T) {
	const user = "info@example.com"
	base := time.Now().Add(-10 * time.Hour).Truncate(time.Second)
	burst := func(at time.Time, n int) (lines []string) {
		for i := range n {
			lines = append(lines, eximLine(at.Add(time.Duration(i)*time.Minute), user, retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"))
		}
		return lines
	}
	single := func(at time.Time) (lines []string) {
		for i := range 10 {
			lines = append(lines, eximLine(at.Add(time.Duration(i)*time.Minute), user, retroTestPTR, "198.51.100.20", "x"))
		}
		return lines
	}
	later := base.Add(3 * time.Hour)
	for name, tc := range map[string]struct {
		lines []string
		want  int
	}{
		"burst only":        {burst(base, 5), 1},
		"single first":      {append(single(base), burst(later, 5)...), 1},
		"single last":       {append(burst(base, 5), single(later)...), 1},
		"two sends an hour": {slices.Concat(burst(base, 2), burst(later, 2), burst(later.Add(2*time.Hour), 2)), 0},
		"single only":       {append(single(base), single(later)...), 0},
	} {
		t.Run(name, func(t *testing.T) {
			withGlobalStore(t, func(*store.DB) {
				scan := func(lines []string) []alert.Finding {
					return ScanEximHistoryForCloudRelay(&config.Config{}, writeEximFixture(t, lines), time.Now(), 24*time.Hour)
				}
				got := scan(tc.lines)
				if len(got) != tc.want {
					t.Fatalf("findings = %d, want %d", len(got), tc.want)
				}
				if tc.want == 0 {
					return
				}
				if !strings.Contains(got[0].Message, "sent 5 authenticated messages from 5 ") {
					t.Errorf("finding = %s, want the burst", got[0].Message)
				}
			})
		})
	}
}

// A stolen mailbox that slows down after a burst is still in use. The finding
// names its newest send, fresh enough to block, and more mail raises it again.
func TestScanRetroNamesTheNewestSendAfterABurst(t *testing.T) {
	const user = "info@example.com"
	now := time.Now().Truncate(time.Second)
	var lines []string
	send := func(at time.Time, ip string) {
		lines = append(lines, eximLine(at, user, retroTestPTR, ip, "x"))
	}
	for i := range 6 {
		send(now.Add(-5*time.Hour+time.Duration(i)*time.Minute), fmt.Sprintf("192.0.2.%d", 10+i))
	}
	for i := range 5 {
		send(now.Add(-4*time.Hour+time.Duration(i)*40*time.Minute), fmt.Sprintf("198.51.100.%d", 10+i))
	}
	withGlobalStore(t, func(*store.DB) {
		for _, last := range []struct {
			ip string
			at time.Time
		}{{"198.51.100.14", now.Add(-80 * time.Minute)}, {"198.51.100.77", now.Add(-time.Minute)}} {
			if last.ip == "198.51.100.77" {
				send(last.at, last.ip)
			}
			path := writeEximFixture(t, lines)
			got := ScanEximHistoryForCloudRelay(&config.Config{}, path, now, 24*time.Hour)
			if len(got) != 1 {
				t.Fatalf("%d findings after the send from %s, want one", len(got), last.ip)
			}
			n := len(lines) - 1
			if f := got[0]; f.SourceIP != last.ip || !f.Observation.ObservedAt.Equal(last.at) ||
				!sameRef(f.Observation, recordRef(t, path, offsetOf(lines, n), lines[n])) {
				t.Errorf("finding names %s at %v, want the newest send, %s at %v", f.SourceIP, f.Observation.ObservedAt, last.ip, last.at)
			}
			if age := now.Sub(got[0].Observation.ObservedAt); age >= admission.RootFreshness {
				t.Errorf("evidence is %v old, too old to act on", age)
			}
			if got := ScanEximHistoryForCloudRelay(&config.Config{}, path, now, 24*time.Hour); len(got) != 0 {
				t.Errorf("no new mail raised it again: %+v", got)
			}
		}
	})
}

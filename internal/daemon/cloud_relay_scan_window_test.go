package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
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

// A stolen mailbox that slows down after a burst is still in use, so each new
// cloud send raises it again and dates the mailbox response. Only an address
// that took part in a burst is named as the attacker: a later sender can be the
// customer's own server.
func TestScanRetroNamesOnlyBurstAddresses(t *testing.T) {
	const user = "info@example.com"
	now := time.Now().Truncate(time.Second)
	var lines []string
	var times []time.Time
	send := func(age time.Duration, ip string) {
		times = append(times, now.Add(-age))
		lines = append(lines, eximLine(now.Add(-age), user, retroTestPTR, ip, "x"))
	}
	for i := range 6 {
		send(5*time.Hour-time.Duration(i)*time.Minute, fmt.Sprintf("192.0.2.%d", 10+i))
	}
	withGlobalStore(t, func(*store.DB) {
		for _, step := range []struct {
			name string
			age  time.Duration
			ip   string
			line int // the send the finding names
		}{
			{"other address, hours later", 3 * time.Hour, "198.51.100.77", 5},
			{"first burst address, still in use", 90 * time.Minute, "192.0.2.10", 7},
			{"other address after that", 20 * time.Minute, "198.51.100.78", 7},
			// Two addresses in this hour are below the limit, three sends are not.
			{"third send within the hour", time.Minute, "198.51.100.79", 9},
		} {
			if step.line == 9 {
				send(10*time.Minute, "198.51.100.78")
				step.line = len(lines)
			}
			send(step.age, step.ip)
			path := writeEximFixture(t, lines)
			got := ScanEximHistoryForCloudRelay(&config.Config{}, path, now, 24*time.Hour)
			if len(got) != 1 {
				t.Fatalf("%s: %d findings, want one", step.name, len(got))
			}
			f, n := got[0], step.line
			if want := eximlog.ClientIP(lines[n]); f.SourceIP != want || !strings.HasSuffix(f.Message, "from "+want) {
				t.Errorf("%s: finding names %s (%s), want %s", step.name, f.SourceIP, f.Message, want)
			}
			if !f.Observation.ObservedAt.Equal(times[n]) || !sameRef(f.Observation, recordRef(t, path, offsetOf(lines, n), lines[n])) {
				t.Errorf("%s: evidence of %v, want line %d of %v", step.name, f.Observation.ObservedAt, n, times[n])
			}
			if !f.LastSendAt.Equal(now.Add(-step.age)) {
				t.Errorf("%s: last send %v, want %v", step.name, f.LastSendAt, now.Add(-step.age))
			}
			if !strings.Contains(f.Details, step.ip) {
				t.Errorf("%s: details leave out %s:\n%s", step.name, step.ip, f.Details)
			}
			if got := ScanEximHistoryForCloudRelay(&config.Config{}, path, now, 24*time.Hour); len(got) != 0 {
				t.Errorf("%s: no new mail raised it again: %+v", step.name, got)
			}
		}
	})
}

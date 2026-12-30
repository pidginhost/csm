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

func TestScanRetroHourMatchesRealtime(t *testing.T) {
	resetCloudRelayState()
	t.Cleanup(resetCloudRelayState)
	const user = "info@example.com"
	base := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	cfg := cloudRelayTestConfig()
	var lines []string
	for i, age := range []time.Duration{0, time.Minute, time.Hour} {
		ip := fmt.Sprintf("192.0.2.%d", 10+i)
		at := base.Add(age)
		lines = append(lines, eximLine(at, user, retroTestPTR, ip, "x"))
		if got := cloudRelayObserve(cfg, user, ip, retroTestPTR, at).findings; len(got) != 0 {
			t.Fatalf("realtime counted a send already one hour old: %+v", got)
		}
	}
	withGlobalStore(t, func(*store.DB) {
		if got := ScanEximHistoryForCloudRelay(cfg, writeEximFixture(t, lines), time.Now(), 24*time.Hour); len(got) != 0 {
			t.Fatalf("replay reported a burst outside the realtime window: %+v", got)
		}
	})
}

func TestScanRetroBoundsBurstAddresses(t *testing.T) {
	acc := newCloudRelayScanAccumulator()
	at := time.Now()
	for i := range 2 * cloudRelayScanMaxEventsPerUser {
		acc.record(cloudRelayScanEvent{at: at, ip: fmt.Sprintf("2001:db8::%x", i+1)})
	}
	want := fmt.Sprintf("2001:db8::%x", 2*cloudRelayScanMaxEventsPerUser)
	if len(acc.burstIPs) != cloudRelayScanMaxEventsPerUser || acc.sourceIP != want {
		t.Errorf("retained %d burst addresses, newest %s, want %d and %s", len(acc.burstIPs), acc.sourceIP, cloudRelayScanMaxEventsPerUser, want)
	}
}

func TestScanRetroUsesServerTimeForBurst(t *testing.T) {
	base := time.Now().Add(-5 * time.Hour).Truncate(time.Second)
	for name, times := range map[string][]time.Duration{
		"reordered burst":         {0, 2 * time.Minute, time.Minute},
		"unrelated later address": {3 * time.Hour, 0, time.Minute, 2 * time.Minute},
		"no burst":                {3 * time.Hour, 0, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			var lines []string
			for i, offset := range times {
				lines = append(lines, eximLine(base.Add(offset), "info@example.com", retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"))
			}
			withGlobalStore(t, func(*store.DB) {
				path := writeEximFixture(t, lines)
				got := ScanEximHistoryForCloudRelay(&config.Config{}, path, time.Now(), 24*time.Hour)
				n := slices.Index(times, 2*time.Minute)
				if n < 0 {
					if len(got) != 0 {
						t.Fatalf("unrelated sends raised %d findings", len(got))
					}
					return
				}
				if len(got) != 1 || !strings.Contains(got[0].Message, "sent 3 authenticated") ||
					got[0].SourceIP != eximlog.ClientIP(lines[n]) || !sameRef(got[0].Observation, recordRef(t, path, offsetOf(lines, n), lines[n])) ||
					!got[0].LastSendAt.Equal(base.Add(slices.Max(times))) {
					t.Fatalf("want the three-send burst and its newest record, got %+v", got)
				}
			})
		})
	}
}

// An arrival logged just after a full batch can be earlier than its last
// record. Both batches contribute to the same window.
func TestScanRetroBurstAcrossReorderedBatch(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	base := now.Add(-time.Hour)
	var lines []string
	for i := range cloudRelayScanMaxEventsPerUser - 2 {
		at := base.Add(-time.Duration(cloudRelayScanMaxEventsPerUser-i) * 2 * time.Hour)
		lines = append(lines, eximLine(at, "info@example.com", retroTestPTR, "192.0.2.1", "x"))
	}
	for i, offset := range []time.Duration{0, 2 * time.Minute, time.Minute} {
		lines = append(lines, eximLine(base.Add(offset), "info@example.com", retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"))
	}
	withGlobalStore(t, func(*store.DB) {
		path := writeEximFixture(t, lines)
		got := ScanEximHistoryForCloudRelay(&config.Config{}, path, now, 2*365*24*time.Hour)
		if len(got) != 1 || got[0].SourceIP != "192.0.2.11" || !got[0].Observation.ObservedAt.Equal(base.Add(2*time.Minute)) {
			t.Fatalf("want the last burst's newest peer, got %+v", got)
		}
	})
}

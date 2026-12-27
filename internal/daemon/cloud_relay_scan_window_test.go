package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// Every 60-minute window counts, as in realtime. The finding names the last
// send of a window over the threshold, not an ordinary send hours later, and
// such a send does not raise it again.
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
				last := base.Add(4 * time.Minute)
				if name == "single first" {
					last = later.Add(4 * time.Minute)
				}
				if f := got[0]; f.SourceIP != "192.0.2.14" || !f.Observation.ObservedAt.Equal(last) || !strings.Contains(f.Message, "sent 5 authenticated messages from 5 ") {
					t.Errorf("finding = %s from %s seen %v, want the burst up to %v", f.Message, f.SourceIP, f.Observation.ObservedAt, last)
				}
				if got := scan(append(tc.lines, single(base.Add(8 * time.Hour))[0])); len(got) != 0 {
					t.Errorf("one more send raised the old burst again: %+v", got)
				}
			})
		})
	}
}

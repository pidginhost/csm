package reporting

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// The gate demanded Critical for every class, but the only producer of the
// bad_asn_egress class emits High, so enabling that class reported nothing
// and nobody could tell. Each check carries its own minimum severity.
func TestGateConsiderUsesPerCheckMinimumSeverity(t *testing.T) {
	g := Gate{Enabled: map[Class]bool{ClassBadASNEgress: true, ClassBruteforce: true}}
	now := time.Now()
	if _, ok := g.Consider(alert.Finding{Severity: alert.High, Check: "bad_asn_outbound", SourceIP: "198.51.100.30", Timestamp: now}); !ok {
		t.Fatal("High bad_asn_outbound was not reported although the class is enabled and its producer never emits Critical")
	}
	if _, ok := g.Consider(alert.Finding{Severity: alert.High, Check: "wp_login_bruteforce", SourceIP: "198.51.100.31", Timestamp: now}); ok {
		t.Fatal("High brute-force finding reported; that check still requires Critical")
	}
}

// A scan can find an old attack in a quiet log, and raises it again each day
// the lines stay there. The report must not make that attack look recent.
func TestGateConsiderReportsWhenTheAttackHappened(t *testing.T) {
	g := Gate{Enabled: map[Class]bool{ClassBruteforce: true}}
	now := time.Unix(1_700_000_000, 0).UTC()
	old := now.Add(-72 * time.Hour)
	for name, tc := range map[string]struct{ observed, want time.Time }{
		"older evidence": {old, old},
		"no log time":    {time.Time{}, now},
		"clock ahead":    {now.Add(time.Minute), now},
	} {
		r, ok := g.Consider(alert.Finding{Severity: alert.High, Check: "webmail_bruteforce", SourceIP: "198.51.100.30",
			Timestamp: now, Observation: alert.Observation{ObservedAt: tc.observed}})
		if !ok || !r.FirstSeen.Equal(tc.want) || !r.LastSeen.Equal(tc.want) {
			t.Errorf("%s: report %+v (sent %v), want both times %v", name, r, ok, tc.want)
		}
	}
}

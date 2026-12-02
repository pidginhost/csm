package incident

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// OpenThreshold is the number of correlated sightings the daemon requires
// before a finding subject to the threshold opens an incident. One isolated
// probe stays a finding; the next correlated one inside the merge window
// promotes both.
const OpenThreshold = 2

// SpraySuppressionFromConfig reads the credential-spray settings from cfg.
// blockExpiry is the first rung of the spray block ladder.
func SpraySuppressionFromConfig(cfg *config.Config, blockExpiry time.Duration) SpraySuppressionConfig {
	s := cfg.Incidents.SpraySuppression
	return SpraySuppressionConfig{
		Enabled:            s.Enabled,
		DryRun:             s.DryRun,
		DistinctMailboxes:  s.DistinctMailboxes,
		BlockExpiry:        blockExpiry,
		SeverityEscalateAt: s.SeverityEscalateAt,
		PerCheck:           cfg.IncidentsSpraySuppressionPerCheck(),
		MaxTrackedIPs:      s.MaxTrackedIPs,
		BlockAtSeverity:    s.BlockAtSeverity,
	}
}

// Replay feeds a recorded finding stream through a correlator set up the
// way the daemon sets one up from cfg, and returns the incidents it formed.
// Rows are fed in time order, each as one observation, with the clock at
// the row's time. An audit log also holds repeat observations the daemon
// does not correlate again, so its replay can count more sightings than the
// host did. Nothing is persisted or blocked and no address is whitelisted.
// A row without a time, or one Finding cannot rebuild, is an error.
func Replay(cfg *config.Config, rows []alert.AuditEvent) ([]Incident, error) {
	ordered := slices.Clone(rows)
	slices.SortStableFunc(ordered, func(a, b alert.AuditEvent) int { return cmp.Compare(a.Timestamp.UnixNano(), b.Timestamp.UnixNano()) })
	var now time.Time
	c := NewCorrelator(CorrelatorConfig{
		OpenThreshold:    OpenThreshold,
		SpraySuppression: SpraySuppressionFromConfig(cfg, 0),
		Now:              func() time.Time { return now },
	})
	for _, row := range ordered {
		if row.Timestamp.IsZero() {
			return nil, fmt.Errorf("replay: row %s has no time", row.FindingID)
		}
		f, err := row.Finding()
		if err != nil {
			return nil, fmt.Errorf("replay: %w", err)
		}
		now = row.Timestamp
		if _, _, err := c.OnFinding(f); err != nil {
			return nil, fmt.Errorf("replay: row %s: %w", row.FindingID, err)
		}
	}
	return c.Snapshot(), nil
}

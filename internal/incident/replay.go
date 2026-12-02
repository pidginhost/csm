package incident

import (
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
func SpraySuppressionFromConfig(cfg *config.Config) SpraySuppressionConfig {
	if cfg == nil {
		return SpraySuppressionConfig{}
	}
	s := cfg.Incidents.SpraySuppression
	return SpraySuppressionConfig{
		Enabled:            s.Enabled,
		DryRun:             s.DryRun,
		DistinctMailboxes:  s.DistinctMailboxes,
		BlockExpiry:        cfg.BlockExpiryDuration(),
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
// host did. Replay applies configured exemptions and crawler ranges.
// Runtime whitelist entries and prior incidents live on the original host.
// A row without a time, or one Finding cannot rebuild, is an error.
func Replay(cfg *config.Config, rows []alert.AuditEvent) ([]Incident, error) {
	// Sort indices to retain input row numbers and avoid moving full findings.
	order := make([]int, len(rows))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return rows[a].Timestamp.Compare(rows[b].Timestamp) })
	var now time.Time
	var whitelist SourceWhitelist
	c := NewCorrelator(CorrelatorConfig{
		OpenThreshold:    OpenThreshold,
		SpraySuppression: SpraySuppressionFromConfig(cfg),
		IsWhitelisted:    func(ip string) bool { return cfg != nil && whitelist.Contains(cfg, ip) },
		Now:              func() time.Time { return now },
	})
	for _, i := range order {
		row := &rows[i]
		if row.Timestamp.IsZero() {
			return nil, fmt.Errorf("replay: row %d has no time", i+1)
		}
		f, err := row.Finding()
		if err != nil {
			return nil, fmt.Errorf("replay: row %d: %w", i+1, err)
		}
		now = f.Timestamp
		if _, _, err := c.OnFinding(f); err != nil {
			return nil, fmt.Errorf("replay: row %d: %w", i+1, err)
		}
	}
	return c.Snapshot(), nil
}

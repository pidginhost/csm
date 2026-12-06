package config

import (
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// BlockExpiryDuration is the operator's configured block duration, the
// first rung of the incident auto-block escalation ladder. An unset or
// unparseable value falls back to a day, matching the firewall default.
func (cfg *Config) BlockExpiryDuration() time.Duration {
	if cfg == nil {
		return 24 * time.Hour
	}
	timeout, err := time.ParseDuration(cfg.AutoResponse.BlockExpiry)
	if err != nil || timeout <= 0 {
		return 24 * time.Hour
	}
	return timeout
}

// PermBlockIntervalDuration is the window temporary blocks are counted in
// for permanent-block escalation. Unset, unparseable or non-positive gives
// the default. Admission keeps repeat-offense history only for
// admission.HistoryRetention, so a longer window runs as that history.
func (cfg *Config) PermBlockIntervalDuration() time.Duration {
	d, _ := time.ParseDuration(DefaultPermBlockInterval)
	if cfg != nil {
		if v, err := time.ParseDuration(cfg.AutoResponse.PermBlockInterval); err == nil && v > 0 {
			d = v
		}
	}
	return min(d, admission.HistoryRetention)
}

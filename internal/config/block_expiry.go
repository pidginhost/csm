package config

import "time"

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

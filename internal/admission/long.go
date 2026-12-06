package admission

import "time"

// LongLifetime is the longest an automatic block lasts under admission,
// unless the configured block expiry is longer.
const LongLifetime = 30 * 24 * time.Hour

// RetirementDue is the first time recovery can check an unknown outcome.
func (a AttemptRecord) RetirementDue(lease time.Duration) time.Time {
	if lease > 0 {
		if drain := a.Reserved.Add(lease); drain.Before(a.ExpiresAt) {
			return drain
		}
	}
	return a.ExpiresAt
}

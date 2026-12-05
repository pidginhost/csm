package admission

import "time"

// LongLifetime is the longest an automatic block lasts under admission,
// unless the configured block expiry is longer.
const LongLifetime = 30 * 24 * time.Hour

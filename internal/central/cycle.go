package central

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

const (
	minPullInterval = 15 * time.Minute
	maxPullInterval = 6 * time.Hour
	firstBackoff    = time.Minute
	maxBackoff      = 30 * time.Minute
	maxRetryAfter   = time.Hour
)

// Cycle refreshes the discovery document, pulls the list when the document
// offers format 2, and returns the delay until the next cycle. Calls are
// serialised; Lookup and Status do not wait for one to finish.
func (c *Client) Cycle(ctx context.Context) (time.Duration, error) {
	c.cycleMu.Lock()
	defer c.cycleMu.Unlock()
	var errs []error
	if err := c.refreshDiscovery(ctx); err != nil {
		errs = append(errs, err)
	}
	c.mu.RLock()
	d := c.discovery
	c.mu.RUnlock()
	var retryAfter time.Duration
	if d != nil && hasFormat(d) {
		wait, err := c.pull(ctx)
		if err != nil {
			errs = append(errs, err)
			retryAfter = wait
		}
	}
	if len(errs) == 0 && d != nil {
		c.backoff = 0
		return clampInterval(d.PullInterval), nil
	}
	c.backoff = nextBackoff(c.backoff)
	return max(jitter(c.backoff), min(retryAfter, maxRetryAfter)), errors.Join(errs...)
}

// clampInterval converts a pull_interval in seconds to a delay within the
// node's bounds, clamping first so a huge value cannot overflow.
func clampInterval(seconds int64) time.Duration {
	lo, hi := int64(minPullInterval/time.Second), int64(maxPullInterval/time.Second)
	return time.Duration(min(max(seconds, lo), hi)) * time.Second
}

// nextBackoff starts at a minute and doubles up to 30 minutes.
func nextBackoff(prev time.Duration) time.Duration {
	if prev <= 0 {
		return firstBackoff
	}
	return min(prev*2, maxBackoff)
}

// jitter spreads d uniformly over [d/2, d].
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d/2 + rand.N(d-d/2+1) // #nosec G404 -- retry spread, not a secret
}

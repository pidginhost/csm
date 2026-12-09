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
// offers format 2 and the pull is due, and returns the delay until the next
// cycle. A failed discovery fetch retries on the backoff without pulling
// the list early. Calls are serialised; Lookup and Status do not wait for
// one to finish.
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
	now := c.cfg.Now()
	var retryAfter, untilPull time.Duration
	if d != nil && hasFormat(d) {
		interval := clampInterval(d.PullInterval)
		// cycleMu makes Cycle the only writer of c.list, so no lock to read it.
		held := c.list != nil && now.Before(c.list.ExpiresAt)
		if wait := c.nextPull.Sub(now); held && wait > 0 && wait <= interval {
			untilPull = wait
		} else if wait, err := c.pull(ctx); err != nil {
			// A shortened interval or a clock step can make the old
			// deadline look valid again by the time the retry wakes.
			c.nextPull = time.Time{}
			errs = append(errs, err)
			retryAfter = wait
		} else {
			untilPull = jitterInterval(interval)
			c.nextPull = c.cfg.Now().Add(untilPull)
		}
	}
	if len(errs) == 0 && d != nil {
		c.backoff = 0
		if untilPull > 0 {
			return untilPull, nil
		}
		return jitterInterval(clampInterval(d.PullInterval)), nil
	}
	c.backoff = nextBackoff(c.backoff)
	delay := max(jitter(c.backoff), min(retryAfter, maxRetryAfter))
	if untilPull > 0 {
		delay = min(delay, untilPull)
	}
	return delay, errors.Join(errs...)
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

// jitterInterval spreads a pull interval uniformly over its last tenth, never
// below the minimum interval, so nodes do not pull in step.
func jitterInterval(d time.Duration) time.Duration {
	lo := max(minPullInterval, d*9/10)
	if d <= lo {
		return d
	}
	return lo + rand.N(d-lo+1) // #nosec G404 -- schedule spread, not a secret
}

// jitter spreads d uniformly over [d/2, d].
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d/2 + rand.N(d-d/2+1) // #nosec G404 -- retry spread, not a secret
}

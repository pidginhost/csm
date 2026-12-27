package daemon

import "time"

// Both protocols see the same socket probe. Remember a down transition even
// for a protocol that had no traffic until the backend recovered. File and
// trusted log readers have separate spray memories and never share resets.
type authOutage struct {
	active     bool
	generation uint64
}

// observe runs under the tracker's lock. Reset by observation order because
// a replay can give the last outage failure and several real retries the
// same timestamp. Only the mail tracker reads outages from the log.
func (o *authOutage) observe(spray *mailSpray, probe func() bool, logDown bool, now time.Time, window time.Duration) (down, reset bool) {
	if spray != nil {
		spray.probeMu.Lock()
		defer spray.probeMu.Unlock()
	}
	probeDown := probe != nil && probe()
	down = logDown || probeDown
	reset = down && !o.active
	o.active = down
	if spray != nil {
		if probeDown && !spray.probeDown || logDown && reset {
			spray.mu.Lock()
			if probeDown && !spray.probeDown {
				spray.outageGeneration++
			}
			spray.forgetOutageFailures(now.Add(-max(window, spray.cfg.TrustAge)))
			spray.mu.Unlock()
		}
		spray.probeDown = probeDown
		reset = reset || o.generation != spray.outageGeneration
		o.generation = spray.outageGeneration
	}
	return down, reset
}

// A short-window compromise still needs the failures preceding a login.
// Move them out of the rate counters without duplicating their history.
func (t *mailAuthTracker) resetOutageCounts(cutoff time.Time) {
	for _, e := range t.ips {
		pruneMailAccountTimes(e.outageAccounts, cutoff)
		pruneMailAccountTimes(e.failedAccounts, cutoff)
		for account, times := range e.failedAccounts {
			if e.outageAccounts == nil {
				e.outageAccounts = make(map[string][]time.Time)
			}
			prior, exists := e.outageAccounts[account]
			if !exists && len(e.outageAccounts) >= slowBruteMaxAccountsPerIP {
				continue
			}
			if cap(times) > slowBruteMaxTimesPerIP {
				times = append([]time.Time(nil), newestTimes(times, slowBruteMaxTimesPerIP)...)
			}
			if len(prior) > 0 {
				times = newestTimes(append(prior, times...), slowBruteMaxTimesPerIP)
			}
			e.outageAccounts[account] = times
		}
		e.times, e.failedAccounts = nil, nil
		e.slowTimes, e.slowAccounts, e.slowUnvouched = nil, nil, time.Time{}
	}
	for _, s := range t.subnets {
		clear(s.ips)
	}
	for _, a := range t.accounts {
		clear(a.ips)
	}
}

// Caller must hold t.mu but not the mail tracker's lock.
func (t *smtpAuthTracker) backendDegraded(now time.Time) bool {
	logDown := false
	// A probe that sees the outage must not wait for the mail tracker, whose
	// failure in progress it makes void.
	if t.mail != nil && (t.backendDownFn == nil || !t.backendDownFn()) {
		t.mail.mu.Lock()
		logDown = t.mail.backendDegraded(now)
		t.mail.mu.Unlock()
	}
	down, reset := t.outage.observe(t.spray, t.backendDownFn, logDown, now, t.window)
	if down && t.spray != nil {
		t.spray.resetSMTPCracks()
	}
	if reset {
		t.hiddenTimes = nil
		for _, e := range t.ips {
			e.times, e.fastAccounts, e.fastUnvouched = nil, nil, time.Time{}
			e.slowTimes, e.slowAccounts, e.slowUnvouched = nil, nil, time.Time{}
		}
		for _, s := range t.subnets {
			clear(s.ips)
		}
		for _, a := range t.accounts {
			clear(a.ips)
		}
	}
	return down
}

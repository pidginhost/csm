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
// same timestamp. Both trackers consult the mail log and the socket probe.
func (o *authOutage) observe(spray *mailSpray, probe func() bool, knownDown bool, now time.Time, window time.Duration) (down, reset bool) {
	if spray != nil {
		spray.probeMu.Lock()
		defer spray.probeMu.Unlock()
	}
	down = knownDown || probe != nil && probe()
	reset = down && !o.active
	if spray != nil {
		if down {
			spray.beginOutage(now, window)
		} else {
			spray.backendDown = false
		}
		reset = reset || !o.active && o.generation != spray.outageGeneration
		o.generation = spray.outageGeneration
	}
	o.active = down
	return down, reset
}

// Only the first observation needs to walk spray memory. No new failures
// can enter until a reader sees recovery. Caller holds probeMu.
func (m *mailSpray) beginOutage(now time.Time, window time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.smtpGeneration++
	if !m.backendDown {
		m.backendDown = true
		m.outageGeneration++
		m.forgetOutageFailures(now.Add(-max(window, m.cfg.TrustAge)))
	}
}

// A login during an outage cannot change spray evidence. Invalidate the
// short counters for both readers, even if neither sees a failed login
// before recovery. An already paused tracker has no counts to clear.
func (m *mailSpray) noteOutageLogin() {
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outageGeneration++
	m.smtpGeneration++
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
	knownDown := false
	// A probe that sees the outage must not wait for the mail tracker, whose
	// failure in progress it makes void.
	if t.mail != nil {
		knownDown = t.backendDownFn != nil && t.backendDownFn()
		if !knownDown {
			t.mail.mu.Lock()
			defer t.mail.mu.Unlock()
			knownDown = t.mail.backendDegraded(now)
		}
	}
	down, reset := t.outage.observe(t.spray, t.backendDownFn, knownDown, now, t.window)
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

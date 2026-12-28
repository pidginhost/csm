package daemon

import (
	"time"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// sessionTrust checks a session against one snapshot of both the active
// failure episode and the longer spray history. It never trains mail trust.
// A login after guesses can only renew standing, and one to an account the
// address cracked cannot even do that.
func (m *mailSpray) sessionTrust(ip, account string, at time.Time) customerTrust {
	key := sprayEvidenceKey(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, window := m.ips[key], m.cfg.Window
	if window <= 0 || entry == nil {
		return customerTrusted
	}
	if trust := entry.crackTrust(account, at, window, mailboxLoginNames); trust != customerTrusted {
		return trust
	}
	names := mailboxLoginNames(account)
	e := sprayIP{failed: make(map[string]sprayFailure, len(entry.failed))}
	if !entry.untracked.IsZero() {
		e.untracked, _ = entry.untrackedLogged.evidenceAt(at, window)
	}
	for name, f := range entry.failed {
		f.last, f.exist = f.logged.evidenceAt(at, window)
		if !f.last.IsZero() {
			e.failed[name] = f
		}
	}
	if failed, _ := e.failedOn(at, m.episodeWindow(0), names...); failed {
		return customerRenewOnly
	}
	if _, tainted := m.taints(&e, names[0], m.untrusted(&e, key, at), at); tainted {
		return customerRenewOnly
	}
	return customerTrusted
}

// A replayed login or a buffered session can precede a crack already in
// memory. Logs with whole seconds cannot distinguish events in a tie.
func (e *sprayIP) crackTrust(account string, at time.Time, window time.Duration, loginNames func(string) []string) customerTrust {
	inWindow := func(t time.Time) bool {
		return !t.IsZero() && t.Unix() <= at.Unix() && at.Sub(t) <= window
	}
	// At the name cap the cracked mailbox can no longer be identified.
	if inWindow(e.revokedOverflow) {
		return customerSummaryOnly
	}
	if len(e.revoked) == 0 {
		return customerTrusted
	}
	for _, name := range loginNames(account) {
		if inWindow(e.revoked[name]) {
			return customerSummaryOnly
		}
	}
	// An operator release clears the failures but keeps the crack. Only
	// failures preceding it rule out a stale device on another mailbox.
	for name, revoked := range e.revoked {
		if !inWindow(revoked) {
			continue
		}
		for _, alias := range loginNames(name) {
			f, ok := e.failed[alias]
			if !ok {
				continue
			}
			if last, _ := f.logged.evidenceAt(revoked, window); inWindow(last) {
				return customerRenewOnly
			}
		}
	}
	return customerTrusted
}

// A clean mail login already passed the tracker's failure checks. Only
// cracks can further restrict customer standing. They use receipt time.
func (m *mailSpray) mailLoginTrust(ip, mailbox string, now time.Time) customerTrust {
	if m == nil {
		return customerTrusted
	}
	key := sprayEvidenceKey(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.ips[key]
	if m.cfg.Window <= 0 || e == nil {
		return customerTrusted
	}
	// The default mail backend also serves hosts without cPanel. There
	// the alternate separators can be part of a different login name.
	names := mailboxLoginNames
	if !platform.Detect().IsCPanel() {
		names = func(name string) []string { return []string{name} }
	}
	return e.crackTrust(mailbox, now, m.cfg.Window, names)
}

const maxSprayPeriodsPerName = 16

// A session read late needs the last failure at or before its login.
// Between attempts closer than both windows the failure cannot
// expire. Keep their endpoints and the time of each mailbox answer.
type failurePeriod struct {
	store.MailFailurePeriod
	older *failurePeriod
}

func (m *mailSpray) failureGapSeconds() int64 {
	return int64(min(m.cfg.Window, m.episodeWindow(0)) / time.Second)
}

func loggedPeriod(first, last time.Time, exist mailboxExistence) store.MailFailurePeriod {
	p := store.MailFailurePeriod{First: first.Unix(), Last: last.Unix()}
	switch exist {
	case mailboxMissing:
		p.FirstMissing = p.First
	case mailboxExists:
		p.FirstExists = p.First
	}
	return p
}

func (p *failurePeriod) extend(q store.MailFailurePeriod, gap int64) {
	// When the oldest gap no longer fits, a positive answer from
	// before it may have expired. Keep only proof from after that gap.
	if p.First-q.Last > gap {
		p.FirstAfterGap = max(p.FirstAfterGap, p.First)
	}
	p.FirstAfterGap = max(p.FirstAfterGap, q.FirstAfterGap)
	p.First, p.Last = min(p.First, q.First), max(p.Last, q.Last)
	if q.FirstMissing != 0 && (p.FirstMissing == 0 || q.FirstMissing < p.FirstMissing) {
		p.FirstMissing = q.FirstMissing
	}
	if p.FirstExists < p.FirstAfterGap {
		p.FirstExists = 0
	}
	if q.FirstExists >= max(p.First, p.FirstAfterGap) && (p.FirstExists == 0 || q.FirstExists < p.FirstExists) {
		p.FirstExists = q.FirstExists
	}
}

// Different readers can report attempts out of order. Keep periods
// newest first, joining any that the new evidence connects. Bound memory
// even for names that keep failing across many episodes. At capacity
// close the oldest gap rather than discard evidence of a possible guess.
func (p *failurePeriod) add(q store.MailFailurePeriod, gap int64) {
	depth := 1
	for p.First-q.Last > gap && depth < maxSprayPeriodsPerName {
		if p.older == nil {
			p.older = &failurePeriod{}
		}
		p = p.older
		depth++
	}
	if p.Last == 0 {
		p.MailFailurePeriod = q
		return
	}
	if q.First-p.Last > gap {
		old := *p
		*p = failurePeriod{MailFailurePeriod: q, older: &old}
		for p.older != nil && depth < maxSprayPeriodsPerName {
			p = p.older
			depth++
		}
		if p.older != nil {
			p.extend(p.older.MailFailurePeriod, gap)
			p.older = nil
		}
		return
	}
	p.extend(q, gap)
	for p.older != nil && p.First-p.older.Last <= gap {
		p.extend(p.older.MailFailurePeriod, gap)
		p.older = p.older.older
	}
}

func (p *failurePeriod) merge(other failurePeriod, gap int64) {
	for q := &other; q != nil; q = q.older {
		p.add(q.MailFailurePeriod, gap)
	}
}

// Inside a period the failure is still active, so the session only
// needs its age relative to each window. Fold answers known by then.
// A quiet spell resets that knowledge only after a full spray window.
func (p *failurePeriod) evidenceAt(at time.Time, window time.Duration) (time.Time, mailboxExistence) {
	sec := at.Unix()
	for p != nil && p.First > sec {
		p = p.older
	}
	if p == nil {
		return time.Time{}, mailboxExistenceUnknown
	}
	last, exist := time.Unix(min(p.Last, sec), 0), mailboxExistenceUnknown
	allowPositive := true
	for {
		if allowPositive && p.FirstExists != 0 && p.FirstExists <= sec {
			return last, mailboxExists
		}
		if p.FirstMissing != 0 && p.FirstMissing <= sec {
			exist = mailboxMissing
		}
		if p.older == nil || p.First-p.older.Last > int64(window/time.Second) {
			return last, exist
		}
		// Earlier evidence can still show a missing name. Only a
		// positive answer needs an unbroken history to excuse it.
		allowPositive = allowPositive && p.FirstAfterGap == 0
		p = p.older
	}
}

func (p *failurePeriod) export(first, last time.Time, exist mailboxExistence) []store.MailFailurePeriod {
	if last.IsZero() || p.older == nil && p.MailFailurePeriod == loggedPeriod(first, last, exist) {
		return nil
	}
	var periods []store.MailFailurePeriod
	for ; p != nil; p = p.older {
		periods = append(periods, p.MailFailurePeriod)
	}
	return periods
}

func (m *mailSpray) loadPeriods(periods []store.MailFailurePeriod, first, last time.Time, exist mailboxExistence) failurePeriod {
	var logged failurePeriod
	for _, p := range periods {
		if p.First <= 0 || p.First > p.Last || p.Last > last.Unix() {
			continue
		}
		if p.FirstMissing < p.First || p.FirstMissing > p.Last {
			p.FirstMissing = 0
		}
		if p.FirstAfterGap < p.First || p.FirstAfterGap > p.Last {
			p.FirstAfterGap = 0
		}
		if p.FirstExists < max(p.First, p.FirstAfterGap) || p.FirstExists > p.Last {
			p.FirstExists = 0
		}
		logged.add(p, m.failureGapSeconds())
	}
	if logged.Last == 0 {
		// Older records have only the receipt times.
		logged.MailFailurePeriod = loggedPeriod(first, last, exist)
	}
	return logged
}

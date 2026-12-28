package daemon

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// smtpIPEntry tracks failed-auth timestamps and suppression state for one IP.
// slowTimes/slowAccounts hold the long-horizon failure history that catches
// attackers pacing below the fast window; slowAccounts maps each targeted
// mailbox to its most recent failure so distinct-target counting can prune.
// slowUnvouched is the latest slow failure the mailbox map does not hold (no
// mailbox, or the map was full), which no login trust can vouch for.
// Login trust lives in mailSpray: a login leaves state here only until its
// address is known to use the mailbox (see noteFreshLogin).
type smtpIPEntry struct {
	times         []time.Time
	slowTimes     []time.Time
	slowAccounts  map[string]time.Time
	slowUnvouched time.Time
	suppressed    time.Time
	lastSeen      time.Time
	// fastAccounts and fastUnvouched are slowAccounts and slowUnvouched for
	// the fast window, so a burst confined to mailboxes the address has
	// login standing on can be told from one that may target anything.
	// fastAccounts keeps each mailbox's newest failure times, enough to tell
	// whether standing still excuses it.
	fastAccounts  map[string][]time.Time
	fastUnvouched time.Time
	// failedAccounts and successAccounts feed the password crack rule: the
	// newest fast window times of failures that checked a password, and of
	// logins from an address not yet known to use the mailbox. Both are
	// keyed by crackMailbox.
	crackGeneration uint64
	failedAccounts  map[string][]time.Time
	successAccounts map[string][]time.Time
	// suspectedSuppressed rate-limits the login standing advisory on its
	// own clock, shared by the fast and slow paths, so a later burst on
	// other mailboxes still reaches the block.
	suspectedSuppressed time.Time
	// episodeStart is the first failure since the fast and slow windows
	// were last both empty; login standing is judged as of it.
	episodeStart time.Time
}

// evictionRank keeps meaningful accumulated evidence behind disposable
// one-shot failure entries. This prevents a fresh one-failure-per-IP flood
// from evicting slow-brute evidence. Login trust has its own pool in
// mailSpray, out of reach of this flood.
func (e *smtpIPEntry) evictionRank(now time.Time, window, slowWindow time.Duration) int {
	if slowWindow > 0 && countTimesAtOrAfter(e.slowTimes, now.Add(-slowWindow)) > 1 {
		return evictionRankProtectedIP
	}
	if hasTimeAtOrAfter(e.times, now.Add(-window)) {
		return evictionRankActiveIP
	}
	return evictionRankIdleIP
}

// smtpSubnetEntry tracks unique attacker IPs within a /24.
type smtpSubnetEntry struct {
	ips        map[string]subnetSighting // ip -> last sighting in window
	suppressed time.Time
	lastSeen   time.Time
}

// smtpAccountEntry tracks unique attacker IPs per mailbox.
type smtpAccountEntry struct {
	ips        map[string]time.Time
	suppressed time.Time
	lastSeen   time.Time
}

// slowBruteMinAccounts is how many distinct mailboxes a single IP's
// long-horizon failures must target before the slow-brute signal fires. A
// misconfigured client with a stale saved password hammers one mailbox; a
// mailbox walk touches several.
const slowBruteMinAccounts = config.SlowBruteMinThreshold

// Slow-brute state is nested inside a tracked IP, so maxTracked cannot bound
// it. These caps match the largest accepted threshold and keep a high-rate
// source or a stream of unique attacker-controlled mailbox names bounded.
const (
	slowBruteMaxTimesPerIP    = config.SlowBruteMaxThreshold
	slowBruteMaxAccountsPerIP = config.SlowBruteMaxThreshold
)

// slowBruteWalkAccounts fires the slow signal on distinct-mailbox breadth
// alone. A walk probing one or two passwords per mailbox stays under any
// failure-count floor forever (observed live: 34 failures across 26
// mailboxes), but no legitimate client fails against this many distinct
// mailboxes from one address without a single success.
const slowBruteWalkAccounts = 10

// pruneSlowAccounts drops per-mailbox last-failure records older than cutoff.
func pruneSlowAccounts(accounts map[string]time.Time, cutoff time.Time) {
	for acct, ts := range accounts {
		if ts.Before(cutoff) {
			delete(accounts, acct)
		}
	}
}

// appendSlowFailure retains the newest bounded history. Validation caps the
// configured threshold at the same value, so a reachable threshold is never
// discarded. Reslicing avoids copying the full history on every event.
func appendSlowFailure(times []time.Time, ts time.Time) []time.Time {
	times = append(times, ts)
	if len(times) > slowBruteMaxTimesPerIP {
		times = times[len(times)-slowBruteMaxTimesPerIP:]
	}
	return times
}

// recordFastAccount is recordSlowAccount keeping each mailbox's newest
// failure times in the window, at most keep of them.
func recordFastAccount(accounts map[string][]time.Time, account string, now, cutoff time.Time, keep int) (map[string][]time.Time, bool) {
	pruneMailAccountTimes(accounts, cutoff)
	if account == "" {
		return accounts, false
	}
	if _, exists := accounts[account]; !exists && len(accounts) >= slowBruteMaxAccountsPerIP {
		return accounts, false
	}
	accounts = appendMailAccountTime(accounts, account, now)
	if times := accounts[account]; len(times) > keep {
		accounts[account] = times[len(times)-keep:]
	}
	return accounts, true
}

// recordSlowAccount prunes before insertion and refuses new keys after the
// per-IP cap. Three distinct live keys are sufficient for detection, so a
// capped map preserves the signal while preventing unique-name memory growth.
// The bool reports whether this event's account is represented in the map.
func recordSlowAccount(accounts map[string]time.Time, account string, now, cutoff time.Time) (map[string]time.Time, bool) {
	pruneSlowAccounts(accounts, cutoff)
	if account == "" {
		return accounts, false
	}
	if accounts == nil {
		accounts = make(map[string]time.Time)
	}
	if _, exists := accounts[account]; exists || len(accounts) < slowBruteMaxAccountsPerIP {
		accounts[account] = now
		return accounts, true
	}
	return accounts, false
}

// smtpAuthTracker aggregates dovecot auth-failure events into three
// detection signals: per-IP brute force, per-/24 password spray, and
// per-mailbox account spray.
//
// Thread-safe; Record may be called concurrently from multiple log readers.
type smtpAuthTracker struct {
	mu sync.Mutex

	perIPThreshold        int
	subnetThreshold       int
	accountSprayThreshold int
	window                time.Duration
	suppression           time.Duration
	slowThreshold         int
	slowWindow            time.Duration
	maxTracked            int
	now                   func() time.Time

	ips      map[string]*smtpIPEntry
	subnets  map[string]*smtpSubnetEntry
	accounts map[string]*smtpAccountEntry

	// Diagnostic counters (guarded by mu): cumulative Record invocations and
	// findings emitted. The daemon logs these so a "zero smtp_bruteforce in
	// production despite thousands of auth failures" can be pinned to either
	// "Record never called" or "called but never crosses threshold".
	recordCalls     int64
	findingsEmitted int64

	// hiddenTimes and hiddenSuppressed are times and suppressed of an
	// smtpIPEntry for the failures whose client hid its address.
	hiddenTimes      []time.Time
	hiddenSuppressed time.Time

	// backendDownFn, when set, reports whether the active socket probe currently
	// sees the mail auth backend down. SMTP-AUTH (exim->dovecot) fails the same
	// way during a cpdoveauthd outage, so suppress brute/subnet auto-block then.
	backendDownFn func() bool
	outage        authOutage

	// spray, when set, is the long-memory login spray detector shared with
	// the IMAP/POP tracker. It holds per-mailbox login trust. Set once at
	// startup before log readers begin.
	spray *mailSpray

	// fileLines marks the tracker that reads only lines from a mail log
	// file: its spray memory holds those lines alone, so they may feed it.
	fileLines bool

	// knownCustomers, when set, remembers each successful login's address.
	// Set once at startup before log readers begin; read without mu.
	knownCustomers *knownCustomers

	// standing, when set, holds login standing shared with the IMAP/POP
	// tracker. Set once at startup before log readers begin.
	standing *loginStanding

	// mail, when set, is the IMAP/POP tracker reading the same kind of log.
	// It answers a password crack seen here. Lock order: this tracker's mu,
	// then mail's. Set once at startup before log readers begin.
	mail *mailAuthTracker

	// Postfix SMTP AUTH pairing state (see smtp_auth_pairing.go), bounded by
	// maxTracked entries each and expired after smtpAuthPairWindow.
	pendingVerdicts          map[string][]smtpPendingVerdict
	authTrouble              map[string]time.Time
	authTroubleOverflowUntil time.Time

	// aliased is set once ips or pendingVerdicts holds a key that is not
	// its address's canonical spelling. Until then a release looks up the
	// canonical key instead of scanning every entry.
	aliased bool
}

// SetBackendDownCheck installs the active-probe callback the tracker consults to
// learn whether the mail auth backend is down. When it returns true, brute-force
// and subnet auto-block are suppressed. Set once at startup before log readers
// begin.
func (t *smtpAuthTracker) SetBackendDownCheck(fn func() bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.backendDownFn = fn
}

// SetSpray installs the shared spray detector. Set once at startup before log
// readers begin.
// SetFileLines marks t as the tracker of lines read from a mail log file,
// with a spray memory of its own. Set once at startup.
func (t *smtpAuthTracker) SetFileLines() { t.fileLines = true }

func (t *smtpAuthTracker) SetSpray(m *mailSpray) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.spray = m
}

// SetKnownCustomers installs the known-customer set. Set once at startup
// before log readers begin.
func (t *smtpAuthTracker) SetKnownCustomers(k *knownCustomers) {
	t.knownCustomers = k
}

// SetLoginStanding installs the login standing index. Set once at startup
// before log readers begin.
func (t *smtpAuthTracker) SetLoginStanding(s *loginStanding) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.standing = s
}

// SetMailTracker installs the tracker that answers password cracks. Set once
// at startup before log readers begin.
func (t *smtpAuthTracker) SetMailTracker(m *mailAuthTracker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mail = m
}

// newSMTPAuthTracker constructs a tracker. `now` is injected so tests can
// use deterministic clocks; pass `time.Now` in production.
func newSMTPAuthTracker(
	perIPThreshold int,
	subnetThreshold int,
	accountSprayThreshold int,
	window time.Duration,
	suppression time.Duration,
	slowThreshold int,
	slowWindow time.Duration,
	maxTracked int,
	now func() time.Time,
) *smtpAuthTracker {
	if now == nil {
		now = time.Now
	}
	return &smtpAuthTracker{
		perIPThreshold:        perIPThreshold,
		subnetThreshold:       subnetThreshold,
		accountSprayThreshold: accountSprayThreshold,
		window:                window,
		suppression:           suppression,
		slowThreshold:         slowThreshold,
		slowWindow:            slowWindow,
		maxTracked:            maxTracked,
		now:                   now,
		ips:                   make(map[string]*smtpIPEntry),
		subnets:               make(map[string]*smtpSubnetEntry),
		accounts:              make(map[string]*smtpAccountEntry),
	}
}

// Size returns the total number of tracked entities (IPs + subnets + accounts).
func (t *smtpAuthTracker) Size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.ips) + len(t.subnets) + len(t.accounts)
}

// Record processes one dovecot auth-failure observation. Returns zero or more
// findings that callers should append to their finding slice.
//
// ip MUST be non-private, non-loopback, and non-infra — callers enforce this
// before invoking Record.
func (t *smtpAuthTracker) Record(ip, account string) []alert.Finding {
	return t.RecordObserved(ip, account, alert.Observation{})
}

// RecordObserved is Record for a failure read from a positioned line: obs
// names that line, so a subnet spray names the line that last counted each
// address.
func (t *smtpAuthTracker) RecordObserved(ip, account string, obs alert.Observation) []alert.Finding {
	return t.RecordFailure(ip, account, mailboxExistenceUnknown, obs)
}

// RecordFailure is RecordObserved for a failure whose log said whether the
// mailbox exists.
func (t *smtpAuthTracker) RecordFailure(ip, account string, exist mailboxExistence, obs alert.Observation) []alert.Finding {
	return t.recordFailure(ip, account, exist, obs, obs.ObservedAt, true, nil)
}

// RecordResolvedFailure is RecordFailure with the mailbox the failure resolved
// to: spray memory counts it against mb, the tracker against the typed account.
// Exim dates the failure separately from the time the file reader saw it.
func (t *smtpAuthTracker) RecordResolvedFailure(ip, account string, mb sprayMailbox, obs alert.Observation, logged time.Time) []alert.Finding {
	return t.recordFailure(ip, account, mb.exist, obs, logged, true, []string{mb.name})
}

// RecordAmbiguousFailure is RecordFailure for a failure whose pending
// answers named different mailboxes. It counts with no mailbox, and the
// spray memory gets the names claimed during pairing, existence unknown.
func (t *smtpAuthTracker) RecordAmbiguousFailure(ip string, names []string, obs alert.Observation) []alert.Finding {
	return t.recordFailure(ip, "", mailboxExistenceUnknown, obs, obs.ObservedAt, true, names)
}

// RecordTemporaryFailure is RecordObserved for a failure the MTA answered
// with a temporary reply: the auth backend, not the password, failed. It
// counts as before but is never spray evidence.
func (t *smtpAuthTracker) RecordTemporaryFailure(ip, account string, obs alert.Observation) []alert.Finding {
	return t.recordFailure(ip, account, mailboxExistenceUnknown, obs, obs.ObservedAt, false, nil)
}

// RecordHiddenFailure counts a failure whose client cannot be told from an
// address its greeting imitates; peers lists them. No address is accused.
func (t *smtpAuthTracker) RecordHiddenFailure(peers string) []alert.Finding {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordCalls++
	now := t.now()
	if t.backendDegraded(now) {
		return nil
	}
	t.hiddenTimes = append(pruneTimes(t.hiddenTimes, now.Add(-t.window)), now)
	if t.perIPThreshold <= 0 || len(t.hiddenTimes) < t.perIPThreshold || now.Before(t.hiddenSuppressed) {
		return nil
	}
	t.hiddenSuppressed = now.Add(t.suppression)
	t.findingsEmitted++
	return []alert.Finding{{
		Severity: alert.High,
		Check:    "smtp_bruteforce",
		Message: fmt.Sprintf("SMTP brute force from a client that hides its address: %d failed auths in %v",
			len(t.hiddenTimes), t.window),
		Details:   "The greeting imitates a client address, so CSM blocked nobody. The client is one of: " + peers,
		Timestamp: now,
		DedupKey:  "hidden",
	}}
}

func (t *smtpAuthTracker) recordFailure(ip, account string, exist mailboxExistence, obs alert.Observation, logged time.Time, credential bool, names []string) []alert.Finding {
	if ip == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.recordCalls++

	now := t.now()

	var findings []alert.Finding

	// During a mail-auth-backend outage exim->dovecot SMTP AUTH fails for every
	// user regardless of password, so the failure-rate signals would mass-block
	// legitimate senders. Suppress them while the probe or the mail log reports
	// the backend down.
	if t.backendDegraded(now) {
		return nil
	}
	cutoff := now.Add(-t.window)

	// --- Per-IP tracker ---
	e, ok := t.ips[ip]
	if !ok {
		e = &smtpIPEntry{}
		t.ips[ip] = e
		t.aliased = t.aliased || sprayAddr(ip) != ip
	}
	e.times = pruneTimes(e.times, cutoff)
	if len(e.times) == 0 && !hasTimeAtOrAfter(e.slowTimes, now.Add(-t.slowWindow)) {
		e.episodeStart = now
	}
	e.times = append(e.times, now)
	// Only a password that failed counts, and not during an outage.
	if credential && account != "" {
		t.standing.NoteFailure(ip, account, now)
	}
	limit := standingFailureCap * t.perIPThreshold
	overCap := func(account string) bool { return t.standingFailureOverCap(ip, account, now) }
	var trackedFast bool
	// Retain enough history for any validated threshold reload, not just
	// today's limit. The existing slow-history bound exceeds the largest
	// accepted fast threshold's standing cap.
	e.fastAccounts, trackedFast = recordFastAccount(e.fastAccounts, normalizeMailAuthAccount(account), now, cutoff, max(slowBruteMaxTimesPerIP, limit+1))
	if !trackedFast {
		e.fastUnvouched = now
	}
	if e.fastUnvouched.Before(cutoff) {
		e.fastUnvouched = time.Time{}
	}
	e.lastSeen = now
	// Standing is judged as of the address's earliest active episode under
	// any spelling. Finding it scans the aliases, so only a standing
	// decision asks for it, not every failure of a flood.
	var standingStart time.Time
	standingAsOf := func() time.Time {
		if standingStart.IsZero() {
			standingStart = e.episodeStart
			if t.standing != nil && t.aliased {
				_, standingStart = t.episodeFailedOn(ip, "")
			}
		}
		return standingStart
	}

	if t.perIPThreshold > 0 && len(e.times) >= t.perIPThreshold {
		switch {
		case standingConfined(t.standing, ip, e.fastAccounts, e.fastUnvouched, standingAsOf(), overCap):
			// Every failure names a mailbox this address has login standing
			// on: a device with an old saved password. It never falls
			// through to the block.
			if !now.Before(e.suspectedSuppressed) {
				e.suspectedSuppressed = now.Add(t.suppression)
				findings = append(findings, loginStandingAdvisory("SMTP", ip, fmt.Sprintf("%d failed auths in %v", len(e.times), t.window),
					formatStandingTargets(e.fastAccounts), now))
			}
		case !now.Before(e.suppressed):
			e.suppressed = now.Add(t.suppression)
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "smtp_bruteforce",
				Message: fmt.Sprintf("SMTP brute force from %s: %d failed auths in %v",
					ip, len(e.times), t.window),
				Details:     "Real-time detection of dovecot_login auth failures",
				Timestamp:   now,
				SourceIP:    ip,
				Attribution: admission.AttributionPeer,
			})
		}
	}

	// --- Long-horizon slow-brute tracker ---
	// Catches attackers pacing below the fast window (e.g. one failure every
	// few minutes for hours). Requiring several distinct target mailboxes
	// separates a mailbox walk from a misconfigured client retrying one stale
	// saved password, which fails against a single mailbox no matter how long
	// it runs.
	if t.slowThreshold > 0 && t.slowWindow > 0 {
		slowCutoff := now.Add(-t.slowWindow)
		e.slowTimes = pruneTimes(e.slowTimes, slowCutoff)
		e.slowTimes = appendSlowFailure(e.slowTimes, now)
		var trackedAccount bool
		e.slowAccounts, trackedAccount = recordSlowAccount(e.slowAccounts, normalizeMailAuthAccount(account), now, slowCutoff)
		if !trackedAccount {
			e.slowUnvouched = now
		}
		if e.slowUnvouched.Before(slowCutoff) {
			e.slowUnvouched = time.Time{}
		}
		if (len(e.slowTimes) >= t.slowThreshold || len(e.slowAccounts) >= slowBruteWalkAccounts) &&
			len(e.slowAccounts) >= slowBruteMinAccounts {
			switch {
			case slowTrusted(t.spray, ip, e.slowAccounts, e.slowUnvouched):
				// Aged login trust on every mailbox: silent, as before.
			case standingConfined(t.standing, ip, e.slowAccounts, e.slowUnvouched, standingAsOf(), overCap):
				if !now.Before(e.suspectedSuppressed) {
					e.suspectedSuppressed = now.Add(t.suppression)
					findings = append(findings, loginStandingAdvisory("SMTP", ip,
						fmt.Sprintf("%d paced auth failures across %d mailboxes in %v", len(e.slowTimes), len(e.slowAccounts), t.slowWindow),
						formatStandingTargets(e.slowAccounts), now))
				}
			case !now.Before(e.suppressed):
				e.suppressed = now.Add(t.suppression)
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "smtp_bruteforce",
					Message: fmt.Sprintf("SMTP brute force from %s: %d failed auths across %d mailboxes in %v",
						ip, len(e.slowTimes), len(e.slowAccounts), t.slowWindow),
					Details:     "Long-horizon detection of paced dovecot_login auth failures that stay below the fast per-IP window",
					Timestamp:   now,
					SourceIP:    ip,
					Attribution: admission.AttributionPeer,
				})
			}
		}
	}

	// --- Long-memory login spray (shared with IMAP/POP) ---
	// The spray memory is shared with IMAP: a line any local user could
	// write must not add evidence a real failure would complete.
	if credential && t.spray != nil && (t.fileLines || trustedMailLogin(obs)) {
		if generation, enabled := t.spray.smtpHistory(&t.outage); enabled && t.mail != nil {
			e.syncCrackHistory(generation)
			e.failedAccounts, _ = recordFastAccount(e.failedAccounts, crackMailbox(account), now, cutoff, max(slowBruteMaxTimesPerIP, limit+1))
		}
		if names == nil {
			names = []string{normalizeSprayMailbox(account)}
		}
		var v *sprayVerdict
		for _, name := range names {
			// Every name is evidence; one failure still raises one verdict.
			if nv := t.spray.trackerFailure(ip, name, exist, logged, e.episodeStart, max(t.window, t.slowWindow), &t.outage); v == nil {
				v = nv
			}
		}
		if v != nil {
			f := sprayFinding(protoSMTP, ip, v, t.spray.Mode(), now)
			// One failure raises one block: the evidence is recorded either
			// way. A per-IP block above already covers this address, unless
			// the spray block carries its own length and takes its place.
			perIPBlock := slices.IndexFunc(findings, func(p alert.Finding) bool { return p.Check == "smtp_bruteforce" })
			f.SprayBreadthOnly = f.BlockTTL > 0 && v.breadthOnly(perIPBlock)
			switch {
			case f.Check != "smtp_bruteforce" || perIPBlock < 0:
				findings = append(findings, f)
			case f.BlockTTL > 0:
				findings[perIPBlock] = f
			}
		}
	}

	// --- Per-/24 subnet tracker (IPv4 only) ---
	if prefix := extractPrefix24Daemon(ip); prefix != "" {
		s, ok := t.subnets[prefix]
		if !ok {
			s = &smtpSubnetEntry{ips: make(map[string]subnetSighting)}
			t.subnets[prefix] = s
		}
		pruneSubnetIPs(s, cutoff)
		s.ips[ip] = subnetSighting{at: now, obs: obs}
		s.lastSeen = now

		if t.subnetThreshold > 0 && len(s.ips) >= t.subnetThreshold && !now.Before(s.suppressed) {
			s.suppressed = now.Add(t.suppression)
			cidr := prefix + ".0/24"
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "smtp_subnet_spray",
				Message: fmt.Sprintf("SMTP password spray from %s.0/24: %d unique IPs in %v",
					prefix, len(s.ips), t.window),
				Details:           "Real-time detection of dovecot_login auth failures from many IPs in one /24",
				Timestamp:         now,
				CIDRs:             []string{cidr},
				SprayConstituents: sprayConstituents(s.ips),
			})
		}
	}

	// --- Per-account spray tracker ---
	if mailbox := accountSprayKey(normalizeMailAuthAccount(account)); mailbox != "" {
		a, ok := t.accounts[mailbox]
		if !ok {
			a = &smtpAccountEntry{ips: make(map[string]time.Time)}
			t.accounts[mailbox] = a
		}
		pruneAccountIPs(a, cutoff)
		a.ips[ip] = now
		a.lastSeen = now

		if t.accountSprayThreshold > 0 && len(a.ips) >= t.accountSprayThreshold && !now.Before(a.suppressed) {
			a.suppressed = now.Add(t.suppression)
			_, acctDomain := alert.SplitEmail(mailbox)
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "smtp_account_spray",
				Message: fmt.Sprintf("SMTP password spray targeting %s: %d unique IPs in %v",
					mailbox, len(a.ips), t.window),
				Details:   "Distributed login attempts across many IPs against one mailbox (visibility only — no auto-block).",
				Timestamp: now,
				SourceIP:  ip,
				Domain:    acctDomain,
				Mailbox:   mailbox,
			})
		}
	}

	t.enforceMaxTracked(ip)
	t.findingsEmitted += int64(len(findings))
	return findings
}

// slowTrusted reports whether ip holds aged login trust on every mailbox its
// slow failures name: a known client's stale saved passwords, not a walk. A
// slow failure the mailbox map does not hold (unvouched set) names nothing
// trust could vouch for. Both trackers call it with their lock held.
func slowTrusted(spray *mailSpray, ip string, accounts map[string]time.Time, unvouched time.Time) bool {
	if spray == nil || !unvouched.IsZero() {
		return false
	}
	mailboxes := make([]string, 0, len(accounts))
	for account := range accounts {
		mailboxes = append(mailboxes, normalizeSprayMailbox(account))
	}
	return spray.TrustedAll(ip, mailboxes)
}

// crackMailbox is the one key the password crack rule counts a login name
// under: cPanel's other login forms name the same mailbox, so guesses that
// mix them still add up.
func crackMailbox(account string) string {
	account = normalizeMailAuthAccount(account)
	// A truncated spray key can name a different login. Only combine
	// alternative separators where the host accepts them as aliases.
	if len(account) > maxSprayMailboxBytes {
		return ""
	}
	if !strings.Contains(account, "@") && strings.ContainsAny(account, cpanelLoginSeparators) {
		if key := accountSprayKey(account); key != "" {
			return key
		}
	}
	return normalizeSprayMailbox(account)
}

func (e *smtpIPEntry) syncCrackHistory(generation uint64) {
	if e.crackGeneration != generation {
		e.failedAccounts, e.successAccounts = nil, nil
		e.crackGeneration = generation
	}
}

// RecordSuccess notes a successful SMTP login on account from ip. A clean
// login earns trust for that mailbox only. A login after repeated failures on
// the same mailbox is judged by the IMAP tracker's crack rule and gets its
// response; one after failures on other mailboxes earns no trust and may be
// reported too. Callers filter infra/private/loopback IPs first.
func (t *smtpAuthTracker) RecordSuccess(ip, account string) (findings []alert.Finding) {
	return t.recordSuccessAt(ip, account, t.now(), syslogFed, true)
}

// recordSuccessAt retains the source time for customer history while the
// brute-force tracker continues to process the event at receipt time. src
// names the log the login came from: the Exim mainlog or Postfix over syslog.
// A login that is not trusted, read from a log any local user can write,
// earns no customer standing or spray trust, as during an auth outage. It can
// still raise a crack alert, which withdraws nothing.
func (t *smtpAuthTracker) recordSuccessAt(ip, account string, at time.Time, src loginSource, trusted bool) (findings []alert.Finding) {
	// Registered before t.mu so it runs after unlock: the customer set takes
	// its own lock. Only a login that counts toward this tracker's login standing
	// earns customer standing; any other is recorded without it.
	earned := false
	if trusted {
		defer func() {
			if earned {
				t.knownCustomers.note(ip, knownCustomerSMTP, account, at, src, t.spray.mailLoginTrust(ip))
			} else {
				t.knownCustomers.Note(ip, knownCustomerSMTP, account, at, src)
			}
		}()
	}
	if ip == "" {
		return nil
	}
	mailbox := normalizeSprayMailbox(account)
	// Registered before the lock so owner resolution runs after unlock.
	defer func() {
		if len(findings) > 0 {
			stampMailAccountOwner(findings, findings[0].Mailbox)
		}
	}()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.spray == nil || (!trusted && !t.fileLines) {
		return nil
	}
	// Serialize the decision, trust update and response with IMAP. A
	// simultaneous login must never see a guessed login as clean history.
	if t.mail != nil {
		t.mail.mu.Lock()
		defer t.mail.mu.Unlock()
	}
	now := t.now()
	if (t.backendDownFn != nil && t.backendDownFn()) || (t.mail != nil && t.mail.backendDegraded(now)) {
		t.spray.noteOutageLogin()
		return nil
	}
	generation, enabled := t.spray.smtpHistory(nil)
	if !enabled {
		return nil
	}
	failed, since := t.episodeFailedOn(ip, mailbox)
	crackKey, cutoff := crackMailbox(account), now.Add(-t.window)
	failures, successes := 0, 0
	own := aliasEntries(t.ips, ip, t.aliased)
	for _, e := range own {
		e.syncCrackHistory(generation)
		failures += countTimesAtOrAfter(e.failedAccounts[crackKey], cutoff)
		successes += countTimesAtOrAfter(e.successAccounts[crackKey], cutoff)
	}
	established, otherMailboxes := false, 0
	if trusted && t.mail != nil && crackKey != "" {
		// Consult restored IMAP history only when the counts could
		// produce a crack. Looking up IP aliases can scan the tracker.
		var entries []*mailIPEntry
		suspect := passwordCracked(failures, successes, false)
		if suspect {
			entries = t.mail.entries(ip)
		}
		established, otherMailboxes = t.spray.smtpGoodSource(ip, crackKey, t.window, entries)
		if suspect && t.pastTrustLimit(own, cutoff) {
			established, otherMailboxes = false, 0
		}
	}
	compromise := t.mail != nil && crackKey != "" && passwordCracked(failures, successes, established)
	// Shared evidence, including other addresses in a /64, gates earning
	// standing. Only this address's episode can take its exemption away.
	standing := compromise && failures <= standingFailureCap*t.perIPThreshold &&
		!t.standing.OverDailyCap(ip, mailbox, now) && t.standing.Has(ip, mailbox, since)
	failed, since = otherProtocolFailures(t.spray, ip, mailbox, max(t.window, t.slowWindow), failed, since)

	// A name too long for a spray key can still raise a spray alert,
	// but must not train the truncated name.
	learn := !compromise && crackKey != ""
	clean, v := t.spray.success(ip, mailbox, learn, standing)
	// Only a clean login from the service's own log earns login standing,
	// and not one after failures on its own mailbox, or ones naming none, in
	// the address's current episode: that may be a guessed password the
	// spray memory still calls clean. An address that had standing when the
	// failures began is the owner.
	if clean && trusted && learn {
		if (!failed && failures == 0) || t.standing.Has(ip, mailbox, since) {
			earned = t.standing.Note(ip, mailbox, at)
		}
		if t.mail != nil && !established {
			t.noteFreshLogin(ip, crackKey, now, cutoff, generation)
		}
	}
	if compromise {
		defer t.mail.enforceMaxTracked(ip)
		findings = t.mail.crackLocked(mailCrack{
			smtp: true, ip: ip, account: crackKey, loginAccount: mailLoginAccount(account), at: at, failures: failures,
			bruteForced: t.perIPThreshold > 0 && failures >= t.perIPThreshold, trusted: trusted, standing: standing, otherMailboxes: otherMailboxes,
		}, now)
	}
	if v != nil {
		if !learn {
			v.Mailbox = mailLoginAccount(account)
		}
		f := sprayFinding(protoSMTP, ip, v, t.spray.Mode(), at)
		findings = strongerCompromise(findings, &f)
	}
	t.findingsEmitted += int64(len(findings))
	return findings
}

// pastTrustLimit reports whether the address failed on one mailbox more often
// than login standing excuses. Known use of a mailbox then excuses no guess.
// Caller must hold t.mu.
func (t *smtpAuthTracker) pastTrustLimit(entries []*smtpIPEntry, cutoff time.Time) bool {
	if t.perIPThreshold <= 0 {
		return false
	}
	failures := make(map[string]int)
	for _, e := range entries {
		for mailbox, times := range e.failedAccounts {
			failures[mailbox] += countTimesAtOrAfter(times, cutoff)
			if failures[mailbox] > standingFailureCap*t.perIPThreshold {
				return true
			}
		}
	}
	return false
}

// noteFreshLogin counts a clean login from an address not yet known to use
// the mailbox. Every accepted message is a login, so known clients leave no
// state here. Caller must hold t.mu.
func (t *smtpAuthTracker) noteFreshLogin(ip, mailbox string, now, cutoff time.Time, generation uint64) {
	e, ok := t.ips[ip]
	if !ok {
		e = &smtpIPEntry{}
		t.ips[ip] = e
		t.aliased = t.aliased || sprayAddr(ip) != ip
	}
	e.syncCrackHistory(generation)
	e.successAccounts, _ = recordFastAccount(e.successAccounts, mailbox, now, cutoff, slowBruteMaxTimesPerIP)
	e.lastSeen = now
	t.enforceMaxTracked(ip)
}

// aliasEntries returns the entries ips holds for ip's address under every
// spelling: only the canonical key until the map holds an alias, then every
// key with the same canonical address. Logs can spell one address two ways.
func aliasEntries[E any](ips map[string]E, ip string, aliased bool) []E {
	canon := sprayAddr(ip)
	if !aliased {
		if e, ok := ips[canon]; ok {
			return []E{e}
		}
		return nil
	}
	var out []E
	for addr, e := range ips {
		if sprayAddr(addr) == canon {
			out = append(out, e)
		}
	}
	return out
}

// standingFailureOverCap counts one mailbox across spellings of the same
// address. Alias entries may not have been pruned yet. Caller holds t.mu.
func (t *smtpAuthTracker) standingFailureOverCap(ip, account string, now time.Time) bool {
	limit, cutoff := standingFailureCap*t.perIPThreshold, now.Add(-t.window)
	n := 0
	for _, e := range aliasEntries(t.ips, ip, t.aliased) {
		n += countTimesAtOrAfter(e.fastAccounts[account], cutoff)
		if n > limit {
			return true
		}
	}
	return t.standing.OverDailyCap(ip, account, now)
}

// episodeFailedOn reports whether ip's current failures, under any spelling
// of the address, include one on the normalised mailbox or one that named
// none, and when the address's active episode began. Caller must hold t.mu.
func (t *smtpAuthTracker) episodeFailedOn(ip, mailbox string) (bool, time.Time) {
	now := t.now()
	cutoff, slowCutoff := now.Add(-t.window), now.Add(-t.slowWindow)
	failed, since := false, time.Time{}
	for _, e := range aliasEntries(t.ips, ip, t.aliased) {
		if !hasTimeAtOrAfter(e.times, cutoff) && !hasTimeAtOrAfter(e.slowTimes, slowCutoff) {
			continue
		}
		// The address's episode began at its earliest active failure under
		// any spelling, whichever mailbox that failure named.
		if since.IsZero() || e.episodeStart.Before(since) {
			since = e.episodeStart
		}
		failed = failed ||
			!e.fastUnvouched.IsZero() && !e.fastUnvouched.Before(cutoff) ||
			!e.slowUnvouched.IsZero() && !e.slowUnvouched.Before(slowCutoff) ||
			failedOnMailboxSince(e.fastAccounts, mailbox, cutoff) || failedOnMailbox(e.slowAccounts, mailbox, slowCutoff)
	}
	return failed, since
}

// otherProtocolFailures folds the shared spray memory's failures on mailbox
// into a tracker's own episode answer: standing is shared by both protocols,
// so a guess over one must keep the other's login from earning it. The
// episode start becomes the earlier of the two.
func otherProtocolFailures(spray *mailSpray, ip, mailbox string, within time.Duration, failed bool, since time.Time) (bool, time.Time) {
	sprayFailed, first := spray.FailedOn(ip, mailbox, within)
	if !sprayFailed {
		return failed, since
	}
	if since.IsZero() || first.Before(since) {
		since = first
	}
	return true, since
}

// failedOnMailbox reports whether accounts holds a failure at or after
// cutoff on the normalised mailbox.
func failedOnMailbox(accounts map[string]time.Time, mailbox string, cutoff time.Time) bool {
	for account, at := range accounts {
		if !at.Before(cutoff) && normalizeSprayMailbox(account) == mailbox {
			return true
		}
	}
	return false
}

// failedOnMailboxSince is failedOnMailbox for per-mailbox failure times.
func failedOnMailboxSince(accounts map[string][]time.Time, mailbox string, cutoff time.Time) bool {
	for account, times := range accounts {
		if hasTimeAtOrAfter(times, cutoff) && normalizeSprayMailbox(account) == mailbox {
			return true
		}
	}
	return false
}

// Forget drops ip's failure counts and pending rejections after an operator
// release, or every address's when ip is empty. Backend outage marks stay.
func (t *smtpAuthTracker) Forget(ip string) {
	ip = sprayAddr(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	forget := func(addr string, e *smtpIPEntry) {
		if len(e.successAccounts) == 0 {
			delete(t.ips, addr)
			return
		}
		// A release clears failures, not the clean logins that a later
		// burst must outweigh.
		*e = smtpIPEntry{successAccounts: e.successAccounts, crackGeneration: e.crackGeneration, lastSeen: e.lastSeen}
	}
	if ip != "" && !t.aliased {
		if e := t.ips[ip]; e != nil {
			forget(ip, e)
		}
		delete(t.pendingVerdicts, ip)
		return
	}
	// A canonical firewall release also covers alternate log spellings.
	for addr, e := range t.ips {
		if ip == "" || sprayAddr(addr) == ip {
			forget(addr, e)
		}
	}
	// Delayed MTA replies must not restore evidence from before the release.
	maps.DeleteFunc(t.pendingVerdicts, func(addr string, _ []smtpPendingVerdict) bool {
		return ip == "" || sprayAddr(addr) == ip
	})
}

// Stats returns cumulative Record invocations and findings emitted since
// startup. Used by the daemon's periodic diagnostic log.
func (t *smtpAuthTracker) Stats() (calls, emits int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.recordCalls, t.findingsEmitted
}

// pruneTimes drops timestamps older than cutoff. Reuses the backing array.
func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	recent := times[:0]
	for _, ts := range times {
		if !ts.Before(cutoff) {
			recent = append(recent, ts)
		}
	}
	return recent
}

// extractPrefix24Daemon returns the first three octets of an IPv4 address as
// "a.b.c", or "" if the input isn't an IPv4 address in dotted-quad form.
func extractPrefix24Daemon(ip string) string {
	parts := 0
	end := 0
	for i := 0; i < len(ip); i++ {
		if ip[i] == '.' {
			parts++
			if parts == 3 {
				end = i
				break
			}
		}
	}
	if parts != 3 {
		return ""
	}
	// Reject IPv6 mapped or containing colons.
	for i := 0; i < end; i++ {
		if ip[i] == ':' {
			return ""
		}
	}
	return ip[:end]
}

// pruneSubnetIPs drops per-/24 IP entries whose last-seen is older than cutoff.
func pruneSubnetIPs(s *smtpSubnetEntry, cutoff time.Time) {
	for ip, seen := range s.ips {
		if seen.at.Before(cutoff) {
			delete(s.ips, ip)
		}
	}
}

// pruneAccountIPs drops per-account IP entries whose last-seen is older than cutoff.
func pruneAccountIPs(a *smtpAccountEntry, cutoff time.Time) {
	for ip, ts := range a.ips {
		if ts.Before(cutoff) {
			delete(a.ips, ip)
		}
	}
}

// Purge removes entries with no recent activity (older than window + suppression).
// Called from a background goroutine every minute.
func (t *smtpAuthTracker) Purge() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	activityCutoff := now.Add(-(t.window + t.suppression))
	slowCutoff := now.Add(-t.slowWindow)

	for k, e := range t.ips {
		e.times = pruneTimes(e.times, now.Add(-t.window))
		pruneMailAccountTimes(e.fastAccounts, now.Add(-t.window))
		pruneMailAccountTimes(e.failedAccounts, now.Add(-t.window))
		pruneMailAccountTimes(e.successAccounts, now.Add(-t.window))
		if e.fastUnvouched.Before(now.Add(-t.window)) {
			e.fastUnvouched = time.Time{}
		}
		e.slowTimes = pruneTimes(e.slowTimes, slowCutoff)
		pruneSlowAccounts(e.slowAccounts, slowCutoff)
		if e.slowUnvouched.Before(slowCutoff) {
			e.slowUnvouched = time.Time{}
		}
		if len(e.times) == 0 && len(e.slowTimes) == 0 && !e.lastSeen.After(activityCutoff) {
			delete(t.ips, k)
		}
	}
	for k, s := range t.subnets {
		pruneSubnetIPs(s, now.Add(-t.window))
		if len(s.ips) == 0 && !s.lastSeen.After(activityCutoff) {
			delete(t.subnets, k)
		}
	}
	t.prunePairing(now)
	for k, a := range t.accounts {
		pruneAccountIPs(a, now.Add(-t.window))
		if len(a.ips) == 0 && !a.lastSeen.After(activityCutoff) {
			delete(t.accounts, k)
		}
	}
}

// enforceMaxTracked evicts the least-recently-seen entries until the total
// number of tracked entities (IPs + subnets + accounts) is <= maxTracked.
// Caller must hold t.mu.
// keepIP is never evicted; see the mail tracker for why the entry a caller
// just wrote must survive its own bookkeeping.
func (t *smtpAuthTracker) enforceMaxTracked(keepIP string) {
	total := len(t.ips) + len(t.subnets) + len(t.accounts)
	if total <= t.maxTracked {
		return
	}
	now := t.now()

	// Ranked like the mail tracker: attacker-chosen account and subnet keys
	// go first, idle sources next, sources with in-window failures or
	// slow-brute evidence last, so a flood of unique mailbox names cannot
	// evict the evidence that governs a source's auto-block decision.
	type victim struct {
		kind string // "ip" | "subnet" | "account"
		key  string
		seen time.Time
		rank int
	}
	victims := make([]victim, 0, total)
	for k, v := range t.ips {
		if k == keepIP {
			continue
		}
		victims = append(victims, victim{"ip", k, v.lastSeen, v.evictionRank(now, t.window, t.slowWindow)})
	}
	for k, v := range t.subnets {
		victims = append(victims, victim{"subnet", k, v.lastSeen, evictionRankSubnet})
	}
	for k, v := range t.accounts {
		victims = append(victims, victim{"account", k, v.lastSeen, evictionRankAccount})
	}
	sort.Slice(victims, func(i, j int) bool {
		if victims[i].rank != victims[j].rank {
			return victims[i].rank < victims[j].rank
		}
		return victims[i].seen.Before(victims[j].seen)
	})

	// Evict to 95% of cap so subsequent inserts don't re-trigger the sort.
	target := t.maxTracked * 95 / 100
	for i := 0; i < len(victims); i++ {
		if len(t.ips)+len(t.subnets)+len(t.accounts) <= target {
			break
		}
		v := victims[i]
		switch v.kind {
		case "ip":
			delete(t.ips, v.key)
		case "subnet":
			delete(t.subnets, v.key)
		case "account":
			delete(t.accounts, v.key)
		}
	}
}

package daemon

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// mailIPEntry tracks failed-auth timestamps, successful-login timestamps, the
// mailboxes seen on each side, and suppression state for one IP. The mailbox
// context keeps unrelated successful logins from hiding a mailbox attack.
type mailIPEntry struct {
	times           []time.Time
	succ            []time.Time
	successAccounts map[string][]time.Time
	failedAccounts  map[string][]time.Time
	// Only the compromise detector counts failures from an outage.
	outageAccounts map[string][]time.Time
	// Long-horizon state for the slow-brute signal: bounded failure timestamps,
	// bounded per-mailbox last-failure times, and the most recent failure not
	// represented in the mailbox map. An unattributed or overflowed failure
	// prevents the bounded named-mailbox set from exempting activity it cannot
	// vouch for. Login trust lives in mailSpray.
	slowTimes     []time.Time
	slowAccounts  map[string]time.Time
	slowUnvouched time.Time
	// goodFirst/goodLast record, per mailbox, the earliest and most recent
	// successful auth from this IP within mailGoodSourceTTL. They outlive the
	// short failure window so an established legitimate sender (e.g. a working
	// POP3 profile) is not mistaken for an attacker when a second misconfigured
	// profile produces a burst of auth failures.
	goodFirst  map[string]time.Time
	goodLast   map[string]time.Time
	suppressed time.Time
	// suspectedSuppressed rate-limits the advisory mail_bruteforce_suspected
	// finding independently of the auto-block clock, so a misconfigured client
	// is surfaced once per window without firing repeatedly, yet a later
	// escalation to a real spray can still reach the auto-block path.
	suspectedSuppressed time.Time
	lastSeen            time.Time
	// episodeStart is the first failure since the fast and slow failure
	// windows were last both empty. Login standing is judged as of it, so
	// a login after an attack began cannot excuse that attack.
	episodeStart time.Time
}

// recordGoodAuth notes a successful auth for account at now, maintaining the
// established-sender window. A success after a gap longer than the TTL starts a
// fresh relationship. Caller must hold t.mu.
func (e *mailIPEntry) recordGoodAuth(account string, now time.Time) {
	if account == "" {
		return
	}
	if e.goodFirst == nil {
		e.goodFirst = make(map[string]time.Time)
		e.goodLast = make(map[string]time.Time)
	}
	if last, ok := e.goodLast[account]; !ok || now.Sub(last) > mailGoodSourceTTL {
		e.goodFirst[account] = now
	}
	e.goodLast[account] = now
	if len(e.goodLast) > mailGoodSourceMaxAccountsPerIP {
		e.evictOldestGoodSource()
	}
}

// evictOldestGoodSource drops the least-recently-successful mailbox so a single
// IP's good-source records stay bounded. Caller must hold t.mu.
func (e *mailIPEntry) evictOldestGoodSource() {
	var oldestAcct string
	var oldest time.Time
	for acct, ts := range e.goodLast {
		if oldestAcct == "" || ts.Before(oldest) {
			oldestAcct, oldest = acct, ts
		}
	}
	delete(e.goodLast, oldestAcct)
	delete(e.goodFirst, oldestAcct)
}

// pruneGoodSource drops good-source records whose most recent success is older
// than cutoff (now - mailGoodSourceTTL). Caller must hold t.mu.
func (e *mailIPEntry) pruneGoodSource(cutoff time.Time) {
	for account, last := range e.goodLast {
		if last.Before(cutoff) {
			delete(e.goodLast, account)
			delete(e.goodFirst, account)
		}
	}
}

// establishedGood reports whether this IP is an established legitimate sender
// for account: it authenticated successfully longer ago than the failure window
// (so the current failure burst is not its first contact) and recently enough
// to still be live. Caller must hold t.mu.
func (e *mailIPEntry) establishedGood(account string, now time.Time, window time.Duration) bool {
	last, ok := e.goodLast[account]
	if !ok || now.Sub(last) > mailGoodSourceTTL {
		return false
	}
	return now.Sub(e.goodFirst[account]) >= window
}

// establishedOtherGoodAccounts counts mailboxes other than account for which
// this IP holds established good standing from before the active attack.
// Standing learned alongside its failures cannot vouch for that attack even
// after it ages. Caller must hold t.mu.
func establishedOtherGoodAccounts(entries []*mailIPEntry, account string, now time.Time, window time.Duration, failuresSince time.Time) int {
	mailboxes := make(map[string]struct{})
	for _, e := range entries {
		for acct := range e.goodLast {
			if !e.establishedGood(acct, now, window) || !failuresSince.IsZero() && !e.goodFirst[acct].Before(failuresSince) {
				continue
			}
			if key := mailCrackKey(acct); key != account {
				mailboxes[key] = struct{}{}
			}
		}
	}
	return len(mailboxes)
}

// establishedGoodConfined reports whether this IP looks like a misconfigured
// legitimate client rather than a brute-forcer: every current failure is
// attributed to a named mailbox, and every one of those failing mailboxes is a
// mailbox this IP holds ESTABLISHED good standing for (it authenticated
// successfully to that same mailbox longer ago than the failure window and
// recently enough to still be live). When true the per-IP signal is downgraded
// to an advisory rather than a firewall block, so a source whose own working
// mailbox now fails on a stale saved password (e.g. POP3 succeeds while IMAP
// fails on the same box) is not locked out.
//
// Good standing is scoped to the (IP, mailbox) identity that earned it: standing
// on mailbox A does NOT vouch for failures on a different mailbox B the IP has
// never signed into. The earlier count-only bound (failing count <= good count)
// was identity-blind and let a source with good standing on N of its own
// mailboxes brute-force N unrelated victim mailboxes indefinitely without ever
// auto-blocking. A fresh same-window "success" is not established, so padding
// earns no downgrade, and the compromise and spray detectors stay fully armed.
// Caller must hold t.mu and must have pruned
// e.times/e.failedAccounts/e.successAccounts to the window.
func (e *mailIPEntry) establishedGoodConfined(now time.Time, window time.Duration) bool {
	failing := len(e.failedAccounts)
	if failing == 0 {
		return false
	}
	named := 0
	for account, times := range e.failedAccounts {
		named += len(times)
		if !e.establishedGood(account, now, window) {
			return false
		}
	}
	// Accountless failures (no user= in the log line) could target anything; a
	// good source's standing must not hide them.
	return named == len(e.times)
}

// confinedToStanding is establishedGoodConfined where a failing mailbox may
// also be one the address has login standing on (has). The caller applies
// the failure cap across address aliases in has, holds t.mu and prunes the
// window state.
func (e *mailIPEntry) confinedToStanding(now time.Time, window time.Duration, has func(account string) bool) bool {
	if len(e.failedAccounts) == 0 {
		return false
	}
	named := 0
	for account, times := range e.failedAccounts {
		named += len(times)
		if !e.establishedGood(account, now, window) && !has(account) {
			return false
		}
	}
	return named == len(e.times)
}

// Only ASCII case is an alias. Unicode lowercasing can turn a distinct login
// name into an ASCII mailbox and lend it that mailbox's trust.
func normalizeMailAuthAccount(account string) string {
	// Replacing invalid bytes with a Unicode replacement character would
	// merge malformed attempts with a different, valid login name.
	if !utf8.ValidString(account) {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, strings.TrimSpace(account))
}

// slowConfinedToEstablishedGood reports whether every mailbox the slow-window
// failures target is one this IP holds established good standing for -- the
// shared-device-with-stale-credentials shape the fast path downgrades to an
// advisory. Caller must hold t.mu and must have pruned e.slowAccounts.
func (e *mailIPEntry) slowConfinedToEstablishedGood(now time.Time, window time.Duration) bool {
	if len(e.slowAccounts) == 0 || !e.slowUnvouched.IsZero() {
		return false
	}
	for acct := range e.slowAccounts {
		if !e.establishedGood(acct, now, window) {
			return false
		}
	}
	return true
}

// recentGoodCount returns how many distinct mailboxes this IP succeeded on
// recently enough to still be on record (last success within
// mailGoodSourceTTL), regardless of whether that standing has aged past the
// failure window. Unlike establishedGood it does not require the
// relationship to predate the burst, so it recognizes a legitimate sender whose
// standing is only seconds old -- a cold-started daemon before persisted
// standing re-ages, or a customer returning after the snapshot expired. Caller
// must hold t.mu.
func (e *mailIPEntry) recentGoodCount(now time.Time) int {
	n := 0
	for _, last := range e.goodLast {
		if now.Sub(last) <= mailGoodSourceTTL {
			n++
		}
	}
	return n
}

// looksLikeFreshGoodSourceFP reports the cold-start/misconfiguration
// false-positive shape: the same confined, named, non-cracking failure set that
// establishedGoodConfined downgrades, but bounded by the IP's recent-success
// footprint instead of its established (aged) one. It is true exactly when the
// only reason the burst was not downgraded to an advisory is that the source's
// good standing is too fresh to have aged past the window. The auto-block still
// fires -- a fresh success cannot be trusted to grant a brute-force bypass, or a
// padding login would buy an attacker slack -- but the finding is annotated so
// an operator can spot a likely false positive without reconstructing the mail
// log by hand. Caller must hold t.mu and must have pruned the window state.
func (e *mailIPEntry) looksLikeFreshGoodSourceFP(now time.Time, window time.Duration) bool {
	failing := len(e.failedAccounts)
	if failing == 0 {
		return false
	}
	named := 0
	for account, times := range e.failedAccounts {
		named += len(times)
		if e.isCrackInProgress(account, now, window) {
			return false
		}
	}
	if named != len(e.times) {
		return false
	}
	return failing <= e.recentGoodCount(now)
}

// mailFailTarget is one mailbox this IP's in-window failures hit, with the
// failure count for that mailbox.
type mailFailTarget struct {
	Account string
	Count   int
}

// failTargets summarizes which mailboxes this IP's in-window failures targeted.
// It returns the per-mailbox counts sorted by count (desc) then account name
// (asc) for deterministic output, plus how many failures carried no mailbox
// (dovecot lines with no user=). Caller must hold t.mu and must have pruned
// e.times and e.failedAccounts to the window.
func (e *mailIPEntry) failTargets() ([]mailFailTarget, int) {
	named := 0
	targets := make([]mailFailTarget, 0, len(e.failedAccounts))
	for account, times := range e.failedAccounts {
		named += len(times)
		targets = append(targets, mailFailTarget{Account: account, Count: len(times)})
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Count != targets[j].Count {
			return targets[i].Count > targets[j].Count
		}
		return targets[i].Account < targets[j].Account
	})
	return targets, len(e.times) - named
}

// Unsafe account bytes are hex-escaped so a crafted user= value cannot add
// fake target separators, new alert lines, or path-looking tokens.
func formatMailFailTargetAccount(account string) string {
	truncated := false
	if len(account) > maxMailTargetAccountDisplayBytes {
		account = account[:maxMailTargetAccountDisplayBytes]
		truncated = true
	}
	if isPlainMailFailTargetAccount(account) {
		if truncated {
			return account + "..."
		}
		return account
	}
	var b strings.Builder
	b.WriteString(`account="`)
	for i := 0; i < len(account); i++ {
		c := account[i]
		if isPlainMailFailTargetAccountByte(c) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, `\x%02x`, c)
	}
	if truncated {
		b.WriteString("...")
	}
	b.WriteByte('"')
	return b.String()
}

func isPlainMailFailTargetAccount(account string) bool {
	if account == "" {
		return false
	}
	for i := 0; i < len(account); i++ {
		if !isPlainMailFailTargetAccountByte(account[i]) {
			return false
		}
	}
	return true
}

func isPlainMailFailTargetAccountByte(c byte) bool {
	return c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' ||
		strings.ContainsRune("@._+-=%*", rune(c))
}

// formatMailFailTargets renders the target summary for a mail brute-force
// finding: the mailboxes hit with their failure counts (at most max named, the
// rest collapsed into "(+N more)") and a count of failures that named no
// mailbox. Returns "" when there is nothing to report.
func formatMailFailTargets(targets []mailFailTarget, accountless, max int) string {
	if len(targets) == 0 && accountless <= 0 {
		return ""
	}
	listed := targets
	remainder := 0
	if max > 0 && len(targets) > max {
		listed = targets[:max]
		remainder = len(targets) - max
	}
	var b strings.Builder
	b.WriteString("Targets: ")
	for i, tg := range listed {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s (%d)", formatMailFailTargetAccount(tg.Account), tg.Count)
	}
	if remainder > 0 {
		fmt.Fprintf(&b, " (+%d more)", remainder)
	}
	if accountless > 0 {
		if len(listed) > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%d with no mailbox", accountless)
	}
	return b.String()
}

// successDominant reports whether this IP behaves like a legit busy client
// rather than a brute-forcer: it has successful logins in the window, at least
// as many successes as failures, and the successful mailboxes explain the failed
// mailbox set. Caller must hold t.mu and must have pruned the slices and account
// maps to the current window first.
func (e *mailIPEntry) successDominant() bool {
	if len(e.succ) == 0 || len(e.succ) < len(e.times) || len(e.failedAccounts) == 0 {
		return false
	}
	named := 0
	for account, failures := range e.failedAccounts {
		named += len(failures)
		if len(e.successAccounts[account]) < len(failures) {
			return false
		}
	}
	return named == len(e.times)
}

func (e *mailIPEntry) accountSuccessDominant(account string) bool {
	failures := len(e.failedAccounts[account])
	return failures > 0 && len(e.successAccounts[account]) >= failures
}

// isCrackInProgress reports whether same-account successes mixed with failures
// look like a guessing breakthrough rather than a flaky legitimate client.
//
// An account the IP holds established good standing for (it has owned the
// mailbox longer than the window) is exempt: a mix of successes and failures
// there is an intermittent or stale-on-one-device client, the same mistype
// signal RecordSuccess uses to suppress compromise. Only a fresh, non-established
// in-window success that does not dominate the failures is treated as a crack:
// that is the attacker-just-guessed-it shape. Caller must hold t.mu.
func (e *mailIPEntry) isCrackInProgress(account string, now time.Time, window time.Duration) bool {
	if e.establishedGood(account, now, window) {
		return false
	}
	cutoff := now.Add(-window)
	for _, ts := range e.successAccounts[account] {
		if ts.After(cutoff) {
			return !e.accountSuccessDominant(account)
		}
	}
	return false
}

// goodSourceTimes is the persisted established-sender window for one mailbox:
// the earliest and most recent successful auth from an IP.
type goodSourceTimes struct {
	First time.Time
	Last  time.Time
}

// goodSourceSnapshot maps ip -> account -> goodSourceTimes. It is persisted
// across daemon restarts so established good standing survives a restart and the
// post-restart cold-start window does not re-open the brute-force false-positive
// window (a customer's working profile would otherwise have to re-authenticate
// and re-age past the failure window before its stale-password profile stops
// being mistaken for an attacker).
type goodSourceSnapshot map[string]map[string]goodSourceTimes

// ExportGoodSource snapshots the established-sender records for persistence.
// Only good-source state is exported; short-lived failure/success window state
// is intentionally not persisted.
func (t *mailAuthTracker) ExportGoodSource() goodSourceSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := make(goodSourceSnapshot)
	for ip, e := range t.ips {
		if len(e.goodLast) == 0 {
			continue
		}
		accts := make(map[string]goodSourceTimes, len(e.goodLast))
		for acct, last := range e.goodLast {
			accts[acct] = goodSourceTimes{First: e.goodFirst[acct], Last: last}
		}
		snap[ip] = accts
	}
	return snap
}

// LoadGoodSource seeds established-sender records from a persisted snapshot,
// dropping any whose most recent success is already older than the good-source
// TTL. Intended for one-time startup seeding; a record newer than the snapshot
// (a success already observed this run) keeps its Last time, while colliding
// normalized mailbox records keep the earliest First time.
func (t *mailAuthTracker) LoadGoodSource(snap goodSourceSnapshot, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := now.Add(-mailGoodSourceTTL)
	for ip, accts := range snap {
		for acct, ts := range accts {
			acct = normalizeMailAuthAccount(acct)
			if ip == "" || acct == "" || !validGoodSourceTimes(ts, cutoff) {
				continue
			}
			e := t.entry(ip)
			if e.goodFirst == nil {
				e.goodFirst = make(map[string]time.Time)
				e.goodLast = make(map[string]time.Time)
			}
			if cur, ok := e.goodFirst[acct]; !ok || ts.First.Before(cur) {
				e.goodFirst[acct] = ts.First
			}
			if cur, ok := e.goodLast[acct]; !ok || ts.Last.After(cur) {
				e.goodLast[acct] = ts.Last
			}
			if e.goodLast[acct].After(e.lastSeen) {
				e.lastSeen = e.goodLast[acct]
			}
			if len(e.goodLast) > mailGoodSourceMaxAccountsPerIP {
				e.evictOldestGoodSource()
			}
		}
	}
	t.enforceMaxTracked("")
}

func validGoodSourceTimes(ts goodSourceTimes, cutoff time.Time) bool {
	return !ts.First.IsZero() &&
		!ts.Last.IsZero() &&
		!ts.First.After(ts.Last) &&
		!ts.Last.Before(cutoff)
}

// loadMailGoodSource seeds the tracker before log readers start, so first
// post-startup auth failures see the persisted standing instead of cold state.
func (d *Daemon) loadMailGoodSource() {
	if d.mailAuthTracker == nil {
		return
	}
	if sdb := store.Global(); sdb != nil {
		snap, err := sdb.LoadMailGoodSource()
		if err != nil {
			csmlog.Warn("mail good-source load failed", "err", err)
			return
		}
		d.mailAuthTracker.LoadGoodSource(storeToGoodSourceSnapshot(snap), d.mailAuthTracker.now())
	}
}

// persistMailGoodSource writes the tracker's established good-source snapshot to
// the store so it survives a restart. No-op when the store or tracker is absent.
func (d *Daemon) persistMailGoodSource() {
	if d.mailAuthTracker == nil {
		return
	}
	if sdb := store.Global(); sdb != nil {
		snap := goodSourceSnapshotToStore(d.mailAuthTracker.ExportGoodSource())
		if err := sdb.SaveMailGoodSource(snap); err != nil {
			csmlog.Warn("mail good-source persistence failed", "err", err)
		}
	}
}

func storeToGoodSourceSnapshot(in map[string]map[string]store.GoodSourcePair) goodSourceSnapshot {
	out := make(goodSourceSnapshot, len(in))
	for ip, accts := range in {
		m := make(map[string]goodSourceTimes, len(accts))
		for a, p := range accts {
			m[a] = goodSourceTimes{First: p.First, Last: p.Last}
		}
		out[ip] = m
	}
	return out
}

func goodSourceSnapshotToStore(in goodSourceSnapshot) map[string]map[string]store.GoodSourcePair {
	out := make(map[string]map[string]store.GoodSourcePair, len(in))
	for ip, accts := range in {
		m := make(map[string]store.GoodSourcePair, len(accts))
		for a, ts := range accts {
			m[a] = store.GoodSourcePair{First: ts.First, Last: ts.Last}
		}
		out[ip] = m
	}
	return out
}

// mailSubnetEntry tracks unique attacker IPs within a /24.
type mailSubnetEntry struct {
	ips        map[string]subnetSighting
	suppressed time.Time
	lastSeen   time.Time
}

// mailAccountEntry tracks unique attacker IPs per mailbox, plus a separate
// suppression clock for compromise findings emitted by RecordSuccess.
type mailAccountEntry struct {
	ips                  map[string]time.Time
	suppressed           time.Time
	compromiseSuppressed time.Time
	// untrustedCompromiseSuppressed is the quiet period of alerts from
	// logins read from a log any local user can write.
	untrustedCompromiseSuppressed time.Time
	// A weak crack must not silence a later guessed login that can suspend
	// on its own. Both classes use the configured alert quiet period.
	bruteCompromiseSuppressed          time.Time
	untrustedBruteCompromiseSuppressed time.Time
	// Advisories without mailbox evidence cannot silence a later crack.
	advisoryCompromiseSuppressed          time.Time
	untrustedAdvisoryCompromiseSuppressed time.Time
	lastSeen                              time.Time
}

// mailBackendDegradedThreshold is how many auth-backend failure observations
// (dovecot unable to reach the credential backend, e.g. cPanel's cpdoveauthd)
// within the tracker window mark the mail auth subsystem as degraded. A healthy
// host produces zero of these; a backend outage produces thousands. While
// degraded, every login fails regardless of credentials, so the per-IP and
// per-subnet brute signals are suppressed to avoid auto-blocking legitimate
// users en masse.
const mailBackendDegradedThreshold = 10

// mailGoodSourceTTL is how long a successful authentication keeps an (IP,
// mailbox) pair on record as an established legitimate sender. A real owner
// authenticates successfully at least this often; once the last success ages
// past the TTL the standing is forgotten, so an IP cannot be permanently
// whitelisted by a single old success.
const mailGoodSourceTTL = 24 * time.Hour

// mailGoodSourceMaxAccountsPerIP caps how many distinct mailboxes one IP keeps
// good-source records for. A carrier-grade NAT can carry many legitimate
// mailboxes; the cap bounds memory without affecting detection (eviction is
// least-recently-successful first).
const mailGoodSourceMaxAccountsPerIP = 256

// mailEstablishedSourceAccounts is how many OTHER mailboxes an IP must hold
// established good standing on before a compromise finding for one more
// mailbox is downgraded to an advisory (office/agency device pattern).
const mailEstablishedSourceAccounts = 2

// maxMailTargetsListed caps how many mailboxes a brute-force finding names
// before collapsing the rest into a "(+N more)" suffix, so a wide spray does
// not dump dozens of names into one alert.
const maxMailTargetsListed = 5

// maxMailTargetAccountDisplayBytes bounds attacker-controlled account text in
// brute-force Details while keeping normal mailbox names intact.
const maxMailTargetAccountDisplayBytes = 128

// mailAuthTracker aggregates dovecot IMAP/POP3/ManageSieve auth events into
// four detection signals: per-IP brute force, per-/24 password spray,
// per-mailbox account spray, and per-account compromise (success after
// recent failures).
//
// Thread-safe; Record/RecordSuccess may be called concurrently from multiple
// log readers.
type mailAuthTracker struct {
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

	ips      map[string]*mailIPEntry
	subnets  map[string]*mailSubnetEntry
	accounts map[string]*mailAccountEntry

	// Diagnostic counters (guarded by mu): cumulative Record invocations and
	// findings emitted, logged periodically by the daemon to pin whether the
	// non-cPanel dovecot brute-force path sees traffic and escalates.
	recordCalls     int64
	findingsEmitted int64

	// backendErr holds recent auth-backend failure timestamps. While the
	// windowed count is at or above mailBackendDegradedThreshold the auth
	// subsystem is treated as down and brute/subnet auto-block signals are
	// suppressed. backendWarnUntil rate-limits the operator warning to one per
	// suppression window.
	backendErr       []time.Time
	backendWarnUntil time.Time

	// backendDownFn, when set, reports whether the active socket probe currently
	// sees the mail auth backend down. It augments the log-derived backendErr
	// heuristic so suppression also triggers on the authoritative probe signal.
	backendDownFn func() bool
	outage        authOutage

	// spray, when set, is the long-memory login spray detector shared with
	// the SMTP tracker. It holds per-mailbox login trust. Set once at startup
	// before log readers begin.
	spray *mailSpray

	// fileLines marks the tracker that reads only lines from a mail log
	// file: its spray memory holds those lines alone, so they may feed it.
	fileLines bool

	// knownCustomers, when set, remembers each successful login's address.
	// Set once at startup before log readers begin; read without mu.
	knownCustomers *knownCustomers

	// standing, when set, holds login standing shared with the SMTP
	// tracker: trusted logins it earns, and failures confined to mailboxes
	// with standing get an advisory instead of a block. Set once at startup.
	standing *loginStanding

	// Only noncanonical spellings need an index. The cap is checked on
	// every attempt, so one such spelling must not turn it into a full scan.
	aliases map[string]map[string]struct{}
}

// SetLoginStanding installs the login standing index. Set once at startup
// before log readers begin.
func (t *mailAuthTracker) SetLoginStanding(s *loginStanding) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.standing = s
}

// SetBackendDownCheck installs the active-probe callback the tracker consults to
// learn whether the mail auth backend is down. When it returns true, brute-force
// and subnet auto-block are suppressed. Set once at startup before log readers
// begin.
func (t *mailAuthTracker) SetBackendDownCheck(fn func() bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.backendDownFn = fn
}

// SetSpray installs the shared spray detector. Set once at startup before log
// readers begin.
// SetFileLines marks t as the tracker of lines read from a mail log file,
// with a spray memory of its own. Set once at startup.
func (t *mailAuthTracker) SetFileLines() { t.fileLines = true }

func (t *mailAuthTracker) SetSpray(m *mailSpray) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.spray = m
}

// SetKnownCustomers installs the known-customer set. Set once at startup
// before log readers begin.
func (t *mailAuthTracker) SetKnownCustomers(k *knownCustomers) {
	t.knownCustomers = k
}

// newMailAuthTracker constructs a tracker. `now` is injected so tests can
// use deterministic clocks; pass `time.Now` in production.
func newMailAuthTracker(
	perIPThreshold int,
	subnetThreshold int,
	accountSprayThreshold int,
	window time.Duration,
	suppression time.Duration,
	slowThreshold int,
	slowWindow time.Duration,
	maxTracked int,
	now func() time.Time,
) *mailAuthTracker {
	if now == nil {
		now = time.Now
	}
	return &mailAuthTracker{
		perIPThreshold:        perIPThreshold,
		subnetThreshold:       subnetThreshold,
		accountSprayThreshold: accountSprayThreshold,
		window:                window,
		suppression:           suppression,
		slowThreshold:         slowThreshold,
		slowWindow:            slowWindow,
		maxTracked:            maxTracked,
		now:                   now,
		ips:                   make(map[string]*mailIPEntry),
		subnets:               make(map[string]*mailSubnetEntry),
		accounts:              make(map[string]*mailAccountEntry),
	}
}

func (t *mailAuthTracker) entry(ip string) *mailIPEntry {
	if e := t.ips[ip]; e != nil {
		return e
	}
	e := &mailIPEntry{}
	t.ips[ip] = e
	if canonical := sprayAddr(ip); canonical != ip {
		if t.aliases == nil {
			t.aliases = make(map[string]map[string]struct{})
		}
		setAdd(t.aliases, canonical, ip)
	}
	return e
}

func (t *mailAuthTracker) removeEntry(ip string) {
	delete(t.ips, ip)
	if canonical := sprayAddr(ip); canonical != ip {
		setDel(t.aliases, canonical, ip)
	}
}

func (t *mailAuthTracker) entries(ip string) []*mailIPEntry {
	canonical := sprayAddr(ip)
	aliases := t.aliases[canonical]
	entries := make([]*mailIPEntry, 0, 1+len(aliases))
	if e := t.ips[canonical]; e != nil {
		entries = append(entries, e)
	}
	for alias := range aliases {
		entries = append(entries, t.ips[alias])
	}
	return entries
}

// Size returns the total number of tracked entities (IPs + subnets + accounts).
func (t *mailAuthTracker) Size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.ips) + len(t.subnets) + len(t.accounts)
}

// Record processes one dovecot IMAP/POP3/ManageSieve auth-failure observation.
// Returns zero or more findings that callers should append.
//
// ip MUST be non-private, non-loopback, and non-infra — callers enforce this
// before invoking Record.
func (t *mailAuthTracker) Record(ip, account string) []alert.Finding {
	return t.RecordObserved(ip, account, alert.Observation{})
}

// RecordObserved is Record for a failure read from a positioned line: obs
// names that line, so a subnet spray names the line that last counted each
// address.
func (t *mailAuthTracker) RecordObserved(ip, account string, obs alert.Observation) []alert.Finding {
	return t.RecordResolvedObserved(ip, account, sprayMailbox{name: normalizeSprayMailbox(account), exist: mailboxExistenceUnknown}, obs)
}

// RecordResolvedObserved is RecordObserved with the mailbox the failure
// resolved to: spray memory counts it against mb, the tracker against the
// typed account.
func (t *mailAuthTracker) RecordResolvedObserved(ip, account string, mb sprayMailbox, obs alert.Observation) []alert.Finding {
	if ip == "" {
		return nil
	}
	account = normalizeMailAuthAccount(account)
	t.mu.Lock()
	defer t.mu.Unlock()

	t.recordCalls++

	now := t.now()
	var findings []alert.Finding

	// During an auth-backend outage every login fails regardless of password, so
	// the failure-rate signals are meaningless and would mass-block real users.
	// Either the log-derived heuristic or the authoritative socket probe trips it.
	cutoff := now.Add(-t.window)
	degraded, reset := t.outage.observe(t.spray, t.backendDownFn, t.backendDegraded(now), now, t.window)
	if reset {
		t.resetOutageCounts(cutoff)
	}

	// --- Per-IP tracker ---
	e := t.entry(ip)
	e.times = pruneTimes(e.times, cutoff)
	pruneMailAccountTimes(e.outageAccounts, cutoff)
	if len(e.times) == 0 && len(e.outageAccounts) == 0 && !hasTimeAtOrAfter(e.slowTimes, now.Add(-t.slowWindow)) {
		e.episodeStart = now
	}
	if degraded {
		e.outageAccounts, _ = recordFastAccount(e.outageAccounts, account, now, cutoff, slowBruteMaxTimesPerIP)
		e.lastSeen = now
		t.enforceMaxTracked(ip)
		return nil
	}
	pruneMailAccountTimes(e.failedAccounts, cutoff)
	e.times = append(e.times, now)
	e.failedAccounts = appendMailAccountTime(e.failedAccounts, account, now)
	if account != "" {
		t.standing.NoteFailure(ip, account, now)
	}
	e.lastSeen = now
	// A combined fast count must not alert once per spelling. Keep
	// independent slow and spray evidence on its own suppression clock.
	aliased := len(t.aliases) > 0 && len(t.aliases[sprayAddr(ip)]) > 0
	fastSuppressed := now.Before(e.suppressed)
	if aliased {
		for _, other := range t.entries(ip) {
			if now.Before(other.suppressed) {
				fastSuppressed = true
				break
			}
		}
	}
	// Standing is judged at the earliest active episode under any spelling.
	var standingStart time.Time
	standingAsOf := func() time.Time {
		if standingStart.IsZero() {
			standingStart = e.episodeStart
			if t.standing != nil && aliased {
				_, standingStart = t.episodeFailedOn(ip, "", now)
			}
		}
		return standingStart
	}
	overCap := func(account string) bool {
		return t.standingFailureOverCap(ip, account, now, t.accountFailures(ip, account, cutoff))
	}
	// Own logins excuse a stale saved password, never a guessing rate.
	capTarget := sync.OnceValue(func() mailFailTarget { return t.mailboxPastCap(ip, e, cutoff) })
	pastCap := func() bool { return capTarget().Count > 0 }

	// An alternate spelling may contribute the last attempt before it
	// reaches the per-IP threshold on its own.
	if t.perIPThreshold > 0 && (len(e.times) >= t.perIPThreshold || aliased && pastCap()) {
		e.succ = pruneTimes(e.succ, cutoff)
		pruneMailAccountTimes(e.successAccounts, cutoff)
		if !e.successDominant() || pastCap() {
			switch {
			case e.establishedGoodConfined(now, t.window) && !pastCap():
				// Established good source fat-fingering a confined set of its own
				// mailboxes: surface for visibility but do not auto-block, so a
				// stale saved password does not lock out a real customer. A real
				// attack from the same source still blocks via the compromise and
				// spray detectors. Rate-limited on its own clock so escalation to a
				// wider spray can still reach the block path below.
				if now.Before(e.suspectedSuppressed) {
					break
				}
				e.suspectedSuppressed = now.Add(t.suppression)
				details := "Failures are confined to a few named mailboxes from a source with established successful mail auth history; likely a stale saved password, not a brute-force. Visibility only - no auto-block. Compromise and spray detectors remain active."
				targets, accountless := e.failTargets()
				if targetSummary := formatMailFailTargets(targets, accountless, maxMailTargetsListed); targetSummary != "" {
					details += " " + targetSummary + "."
				}
				findings = append(findings, alert.Finding{
					Severity: alert.High,
					Check:    "mail_bruteforce_suspected",
					Message: fmt.Sprintf("Suspected mail misconfiguration from %s: %d failed auths in %v from an established good source (not auto-blocked)",
						ip, len(e.times), t.window),
					Details:   details,
					Timestamp: now,
					SourceIP:  ip,
				})
			case e.confinedToStanding(now, t.window, func(account string) bool {
				return !overCap(account) && t.standing.Has(ip, account, standingAsOf())
			}) && !pastCap():
				// The same shape from a source whose standing on a mailbox rests on
				// earlier days of trusted logins. It never falls through to the block.
				if now.Before(e.suspectedSuppressed) {
					break
				}
				e.suspectedSuppressed = now.Add(t.suppression)
				targets, accountless := e.failTargets()
				findings = append(findings, loginStandingAdvisory("mail", ip, fmt.Sprintf("%d failed auths in %v", len(e.times), t.window),
					formatMailFailTargets(targets, accountless, maxMailTargetsListed), now))
			case !fastSuppressed:
				e.suppressed = now.Add(t.suppression)
				details := "Real-time detection of dovecot imap/pop3/managesieve auth failures."
				if e.looksLikeFreshGoodSourceFP(now, t.window) && !pastCap() {
					details += " Note: this source has recent successful mail auth for one or more other mailboxes, so the failures may be a misconfigured client with a stale saved password rather than an attack. Verify before treating it as a confirmed brute-force."
				}
				count := len(e.times)
				targets, accountless := e.failTargets()
				if target := capTarget(); target.Count > len(e.failedAccounts[target.Account]) {
					// Report the evidence across spellings that actually met the cap.
					count, targets, accountless = target.Count, []mailFailTarget{target}, 0
				}
				if targetSummary := formatMailFailTargets(targets, accountless, maxMailTargetsListed); targetSummary != "" {
					details += " " + targetSummary + "."
				}
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "mail_bruteforce",
					Message: fmt.Sprintf("Mail auth brute force from %s: %d failed auths in %v",
						ip, count, t.window),
					Details:     details,
					Timestamp:   now,
					SourceIP:    ip,
					Attribution: admission.AttributionPeer,
				})
			}
		}
	}

	// --- Long-horizon slow-brute tracker ---
	// Catches attackers pacing below the fast window. The distinct-mailbox
	// requirement separates a mailbox walk from a stale saved password. A
	// source whose paced failures stay confined to mailboxes it holds
	// established good standing or aged login trust for keeps the fast path's
	// advisory treatment instead of escalating to a block.
	if t.slowThreshold > 0 && t.slowWindow > 0 {
		slowCutoff := now.Add(-t.slowWindow)
		e.slowTimes = pruneTimes(e.slowTimes, slowCutoff)
		e.slowTimes = appendSlowFailure(e.slowTimes, now)
		var trackedAccount bool
		e.slowAccounts, trackedAccount = recordSlowAccount(e.slowAccounts, account, now, slowCutoff)
		if !trackedAccount {
			e.slowUnvouched = now
		}
		if e.slowUnvouched.Before(slowCutoff) {
			e.slowUnvouched = time.Time{}
		}
		if (len(e.slowTimes) >= t.slowThreshold || len(e.slowAccounts) >= slowBruteWalkAccounts) &&
			len(e.slowAccounts) >= slowBruteMinAccounts {
			safeSource := (e.slowConfinedToEstablishedGood(now, t.window) ||
				slowTrusted(t.spray, ip, e.slowAccounts, e.slowUnvouched)) && !pastCap()
			standing := !safeSource && !pastCap() && standingConfined(t.standing, ip, e.slowAccounts, e.slowUnvouched, standingAsOf(), overCap)
			switch {
			case safeSource && !now.Before(e.suspectedSuppressed):
				e.suspectedSuppressed = now.Add(t.suppression)
				findings = append(findings, alert.Finding{
					Severity: alert.High,
					Check:    "mail_bruteforce_suspected",
					Message: fmt.Sprintf("Suspected mail misconfiguration from %s: %d paced auth failures across %d mailboxes in %v (not auto-blocked)",
						ip, len(e.slowTimes), len(e.slowAccounts), t.slowWindow),
					Details:   "Long-horizon failures came from a source with established good standing or aged login trust on every named target. Visibility only - no auto-block; compromise and spray detectors remain active.",
					Timestamp: now,
					SourceIP:  ip,
				})
			case standing && !now.Before(e.suspectedSuppressed):
				e.suspectedSuppressed = now.Add(t.suppression)
				findings = append(findings, loginStandingAdvisory("mail", ip,
					fmt.Sprintf("%d paced auth failures across %d mailboxes in %v", len(e.slowTimes), len(e.slowAccounts), t.slowWindow),
					formatStandingTargets(e.slowAccounts), now))
			case !safeSource && !standing && !now.Before(e.suppressed):
				e.suppressed = now.Add(t.suppression)
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "mail_bruteforce",
					Message: fmt.Sprintf("Mail auth brute force from %s: %d failed auths across %d mailboxes in %v",
						ip, len(e.slowTimes), len(e.slowAccounts), t.slowWindow),
					Details:     "Long-horizon detection of paced imap/pop3/managesieve auth failures that stay below the fast per-IP window",
					Timestamp:   now,
					SourceIP:    ip,
					Attribution: admission.AttributionPeer,
				})
			}
		}
	}

	// --- Long-memory login spray (shared with SMTP) ---
	// The spray memory is shared with SMTP: a line any local user could
	// write must not add evidence a real failure would complete.
	if t.spray != nil && (t.fileLines || trustedMailLogin(obs)) {
		if v := t.spray.trackerFailure(ip, mb.name, mb.exist, e.episodeStart, max(t.window, t.slowWindow), &t.outage); v != nil {
			f := sprayFinding(protoMail, ip, v, t.spray.Mode(), now)
			// One block per suppression window: a Dovecot line can carry
			// several attempts, so the spray block shares the per-IP clock
			// with the fast and slow paths. A spray block with its own length
			// takes the place of a per-IP block from this same failure. The
			// evidence is recorded either way.
			perIPBlock := slices.IndexFunc(findings, func(p alert.Finding) bool { return p.Check == "mail_bruteforce" })
			switch {
			case f.Check != "mail_bruteforce":
				findings = append(findings, f)
			case f.BlockTTL > 0 && perIPBlock >= 0:
				findings[perIPBlock] = f
			case !now.Before(e.suppressed):
				e.suppressed = now.Add(t.suppression)
				findings = append(findings, f)
			}
		}
	}

	// --- Per-/24 subnet tracker (IPv4 only) ---
	if prefix := extractPrefix24Daemon(ip); prefix != "" {
		s, ok := t.subnets[prefix]
		if !ok {
			s = &mailSubnetEntry{ips: make(map[string]subnetSighting)}
			t.subnets[prefix] = s
		}
		for ipKey, seen := range s.ips {
			if seen.at.Before(cutoff) {
				delete(s.ips, ipKey)
			}
		}
		s.ips[ip] = subnetSighting{at: now, obs: obs}
		s.lastSeen = now

		if t.subnetThreshold > 0 && len(s.ips) >= t.subnetThreshold && !now.Before(s.suppressed) {
			s.suppressed = now.Add(t.suppression)
			cidr := prefix + ".0/24"
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "mail_subnet_spray",
				Message: fmt.Sprintf("Mail password spray from %s.0/24: %d unique IPs in %v",
					prefix, len(s.ips), t.window),
				Details:           "Real-time detection of mail auth failures from many IPs in one /24",
				Timestamp:         now,
				CIDRs:             []string{cidr},
				SprayConstituents: sprayConstituents(s.ips),
			})
		}
	}

	// --- Per-account spray tracker ---
	if mailbox := accountSprayKey(account); mailbox != "" {
		a, ok := t.accounts[mailbox]
		if !ok {
			a = &mailAccountEntry{ips: make(map[string]time.Time)}
			t.accounts[mailbox] = a
		}
		for ipKey, ts := range a.ips {
			if ts.Before(cutoff) {
				delete(a.ips, ipKey)
			}
		}
		a.ips[ip] = now
		a.lastSeen = now

		if t.accountSprayThreshold > 0 && len(a.ips) >= t.accountSprayThreshold && !now.Before(a.suppressed) {
			a.suppressed = now.Add(t.suppression)
			_, acctDomain := alert.SplitEmail(mailbox)
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "mail_account_spray",
				Message: fmt.Sprintf("Mail password spray targeting %s: %d unique IPs in %v",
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

// The daily limit still applies when the per-IP threshold is off.
func (t *mailAuthTracker) standingFailureOverCap(ip, account string, now time.Time, failures int) bool {
	if t.perIPThreshold > 0 && failures > standingFailureCap*t.perIPThreshold {
		return true
	}
	return t.standing.OverDailyCap(ip, account, now)
}

// mailboxPastCap returns the busiest mailbox if it alone exceeds the
// window cap. The current spelling is already pruned. Other spellings may
// still hold older failures and may name different mailboxes.
func (t *mailAuthTracker) mailboxPastCap(ip string, e *mailIPEntry, cutoff time.Time) mailFailTarget {
	var target mailFailTarget
	limit := standingFailureCap * t.perIPThreshold
	if limit <= 0 || len(t.aliases) == 0 && len(e.times) <= limit {
		return target
	}
	var counts map[string]int
	if len(t.aliases) > 0 {
		for _, other := range t.entries(ip) {
			if other == e {
				continue
			}
			if counts == nil {
				counts = make(map[string]int)
			}
			for account, times := range other.failedAccounts {
				counts[account] += countTimesAtOrAfter(times, cutoff)
			}
		}
	}
	consider := func(account string, n int) {
		if n > limit && (n > target.Count || n == target.Count && account < target.Account) {
			target = mailFailTarget{Account: account, Count: n}
		}
	}
	for account, times := range e.failedAccounts {
		consider(account, len(times)+counts[account])
	}
	for account, n := range counts {
		consider(account, n)
	}
	return target
}

// accountFailures counts failed logins on account from every spelling of ip
// at or after cutoff.
func (t *mailAuthTracker) accountFailures(ip, account string, cutoff time.Time) int {
	n := 0
	for _, e := range t.entries(ip) {
		n += countTimesAtOrAfter(e.failedAccounts[account], cutoff)
	}
	return n
}

// episodeFailedOn reports whether ip's current failures, under any spelling
// of the address, include one on the normalised mailbox or one that named
// none, and when the address's active episode began. Caller must hold t.mu.
func (t *mailAuthTracker) episodeFailedOn(ip, mailbox string, now time.Time) (bool, time.Time) {
	cutoff, slowCutoff := now.Add(-t.window), now.Add(-t.slowWindow)
	failed, since := false, time.Time{}
	for _, e := range t.entries(ip) {
		outageHit := failedOnMailboxSince(e.outageAccounts, mailbox, cutoff)
		if !outageHit && !hasTimeAtOrAfter(e.times, cutoff) && !hasTimeAtOrAfter(e.slowTimes, slowCutoff) {
			continue
		}
		// The address's episode began at its earliest active failure under
		// any spelling, whichever mailbox that failure named.
		if since.IsZero() || e.episodeStart.Before(since) {
			since = e.episodeStart
		}
		hit := !e.slowUnvouched.IsZero() && !e.slowUnvouched.Before(slowCutoff) ||
			failedOnMailbox(e.slowAccounts, mailbox, slowCutoff)
		named := 0
		for account, times := range e.failedAccounts {
			n := countTimesAtOrAfter(times, cutoff)
			named += n
			hit = hit || n > 0 && normalizeSprayMailbox(account) == mailbox
		}
		// A failure in the window with no mailbox could have been on this one.
		failed = failed || outageHit || hit || countTimesAtOrAfter(e.times, cutoff) > named
	}
	return failed, since
}

// Forget drops ip's failure history after an operator release, or every
// address's when ip is empty. Successful logins and good standing stay:
// they describe the mailboxes it logs in to, not the block.
func (t *mailAuthTracker) Forget(ip string) {
	ip = sprayAddr(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	forget := func(e *mailIPEntry) {
		e.times, e.failedAccounts, e.outageAccounts = nil, nil, nil
		e.slowTimes, e.slowAccounts, e.slowUnvouched = nil, nil, time.Time{}
		e.suppressed, e.suspectedSuppressed = time.Time{}, time.Time{}
	}
	if ip != "" {
		for _, e := range t.entries(ip) {
			forget(e)
		}
		return
	}
	for _, e := range t.ips {
		forget(e)
	}
}

// Stats returns cumulative Record invocations and findings emitted since
// startup. Used by the daemon's periodic diagnostic log.
func (t *mailAuthTracker) Stats() (calls, emits int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.recordCalls, t.findingsEmitted
}

// RecordBackendFailure records one auth-backend failure observation (dovecot
// could not reach the credential backend). It returns a one-shot operator
// warning the first time the subsystem crosses into "degraded" within a
// suppression window, so an outage is visible rather than silently pausing
// detection. Callers feed this from log lines matched by isMailAuthBackendError.
func (t *mailAuthTracker) RecordBackendFailure() []alert.Finding {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.recordBackendFailureTime(now)
	if len(t.backendErr) >= mailBackendDegradedThreshold && t.spray != nil {
		t.spray.resetSMTPCracks()
	}
	if len(t.backendErr) < mailBackendDegradedThreshold || now.Before(t.backendWarnUntil) {
		return nil
	}
	t.backendWarnUntil = now.Add(t.suppression)
	t.findingsEmitted++
	return []alert.Finding{{
		Severity: alert.Warning,
		Check:    "mail_auth_backend_degraded",
		Message: fmt.Sprintf("Mail auth backend degraded: %d backend failures in %v; mail brute-force auto-block paused",
			len(t.backendErr), t.window),
		Details:   "Dovecot could not reach the credential backend (e.g. cpdoveauthd). Logins fail regardless of password, so brute-force and subnet auto-blocks are paused to avoid locking out legitimate users. Investigate the auth daemon.",
		Timestamp: now,
	}}
}

// recordBackendFailureTime keeps only the newest observations needed to prove
// the degraded invariant. Backend outages can flood logs; tracking more than
// the threshold would add memory pressure without changing detection.
func (t *mailAuthTracker) recordBackendFailureTime(now time.Time) {
	t.backendErr = pruneTimes(t.backendErr, now.Add(-t.window))
	if len(t.backendErr) == 0 {
		t.backendErr = nil
	}
	if len(t.backendErr) >= mailBackendDegradedThreshold {
		const keep = mailBackendDegradedThreshold - 1
		if cap(t.backendErr) > mailBackendDegradedThreshold {
			recent := make([]time.Time, mailBackendDegradedThreshold)
			copy(recent, t.backendErr[len(t.backendErr)-keep:])
			recent[keep] = now
			t.backendErr = recent
			return
		}
		copy(t.backendErr, t.backendErr[len(t.backendErr)-keep:])
		t.backendErr = t.backendErr[:mailBackendDegradedThreshold]
		t.backendErr[keep] = now
		return
	}
	t.backendErr = append(t.backendErr, now)
}

// backendDegraded reports whether the mail auth backend looks down: at least
// mailBackendDegradedThreshold backend-failure observations within the window.
// Caller must hold t.mu.
func (t *mailAuthTracker) backendDegraded(now time.Time) bool {
	t.backendErr = pruneTimes(t.backendErr, now.Add(-t.window))
	if len(t.backendErr) == 0 {
		t.backendErr = nil
	}
	return len(t.backendErr) >= mailBackendDegradedThreshold
}

func pruneMailAccountTimes(accounts map[string][]time.Time, cutoff time.Time) {
	for account, times := range accounts {
		times = pruneTimes(times, cutoff)
		if len(times) == 0 {
			delete(accounts, account)
			continue
		}
		accounts[account] = times
	}
}

func appendMailAccountTime(accounts map[string][]time.Time, account string, ts time.Time) map[string][]time.Time {
	if account == "" {
		return accounts
	}
	if accounts == nil {
		accounts = make(map[string][]time.Time)
	}
	accounts[account] = append(accounts[account], ts)
	return accounts
}

// RecordSuccess processes a successful mail login. Emits mail_account_compromised
// when the successful IP has repeated recent failed auths for the same account
// and that mailbox is failure-dominant from this IP. Prior successful logins for
// the same mailbox look like a legit client that merely mistyped. With login
// standing, repeated failures still produce a High advisory without earning
// trust. A login the spray memory does not call clean, one that follows
// failures on other mailboxes, earns no good standing and may be reported too;
// one login raises at most one compromise finding, the stronger.
//
// ip and account MUST both be non-empty. Caller filters infra/private/loopback
// IPs before invoking.
func (t *mailAuthTracker) RecordSuccess(ip, account string) (findings []alert.Finding) {
	return t.recordSuccessAt(ip, account, t.now(), knownCustomerIMAP, true)
}

// recordSuccessAt retains the source time for customer history while the
// brute-force tracker continues to process the event at receipt time. kind
// is imap or pop; Dovecot logs both through syslog. A login that is not
// trusted, read from a log any local user can write, still counts toward a
// compromise but earns no customer standing, good source or spray trust.
// Compromise findings retain the login time for evidence expiry and release.
func (t *mailAuthTracker) recordSuccessAt(ip, account string, at time.Time, kind string, trusted bool) (findings []alert.Finding) {
	// Registered before t.mu so it runs after unlock: the customer set takes
	// its own lock. Only a login that counts toward this tracker's login standing
	// earns customer standing; any other is recorded without it.
	earned := false
	if trusted {
		defer func(account string) {
			if earned {
				t.knownCustomers.NoteTrusted(ip, kind, account, at, syslogFed)
			} else {
				t.knownCustomers.Note(ip, kind, account, at, syslogFed)
			}
		}(account)
	}
	// A tracker key is not an authenticated identity. Keep the logged local
	// part or hosting-account case for owner lookup and mailbox response.
	loginAccount := mailLoginAccount(account)
	account = normalizeMailAuthAccount(account)
	if ip == "" || account == "" {
		return nil
	}
	// Registered before tracker cleanup so resolution sees no held locks.
	// The one finding is stamped for the mailbox it names.
	defer func() {
		if len(findings) > 0 {
			stampMailAccountOwner(findings, findings[0].Mailbox)
		}
	}()
	t.mu.Lock()
	defer t.mu.Unlock()
	// Successes create per-IP entries too; keep the tracker bounded on every
	// path (runs under the held lock, before Unlock).
	defer t.enforceMaxTracked(ip)

	now := t.now()
	cutoff := now.Add(-t.window)

	// Classify the login before recording it: a guessed password must not
	// become success-dominant activity that exempts later failures.
	e := t.entry(ip)
	e.succ = pruneTimes(e.succ, cutoff)
	pruneMailAccountTimes(e.successAccounts, cutoff)
	pruneMailAccountTimes(e.failedAccounts, cutoff)
	e.times = pruneTimes(e.times, cutoff)
	sprayMailbox := normalizeSprayMailbox(account)
	failed, since := t.episodeFailedOn(ip, sprayMailbox, now)
	key := mailCrackKey(account)
	failures, outageFailures, successes, established := t.crackHistory(ip, key, now)
	// Spray evidence also includes other IPv6 addresses in the /64. It
	// gates new standing, but cannot revoke this address's exemption from
	// the IMAP compromise response for its own current failure episode.
	// Failures past the cap are a guessing tool, not a stale saved password.
	standing := !t.standingFailureOverCap(ip, account, now, failures) && t.standing.Has(ip, sprayMailbox, since)
	if t.spray != nil && (trusted || t.fileLines) {
		// The SMTP tracker's failures reach only the shared spray memory.
		failed, since = otherProtocolFailures(t.spray, ip, sprayMailbox, max(t.window, t.slowWindow), failed, since)
	}
	// Classify before the spray detector can learn from this login. Standing
	// softens a compromise but must not turn it into a clean success.
	// A mailbox that already succeeds from this IP, or that it held good
	// source on before the failures, is a legit owner who mistyped.
	failures += outageFailures
	compromise := passwordCracked(failures, successes, established)
	// A guessed-password success should not train the long-lived good-source cache.
	degraded := t.backendDegraded(now) || (t.backendDownFn != nil && t.backendDownFn())
	if degraded && t.spray != nil {
		t.spray.noteOutageLogin()
	}
	recordGoodSource := !degraded && trusted && !compromise
	var sprayed *alert.Finding
	if !degraded && (trusted || t.fileLines) && t.spray != nil {
		clean, v := t.spray.success(ip, sprayMailbox, !compromise, standing)
		if !clean && t.spray.Enabled() {
			recordGoodSource = false
		}
		if v != nil {
			v.Mailbox = loginAccount
			f := sprayFinding(protoMail, ip, v, t.spray.Mode(), at)
			sprayed = &f
		}
	}
	defer func() {
		if recordGoodSource {
			e.succ = append(e.succ, now)
			e.successAccounts = appendMailAccountTime(e.successAccounts, account, now)
			e.recordGoodAuth(account, now)
			// A login after failures on its own mailbox, or ones naming none,
			// in this episode may be a password guessed below the crack
			// threshold; an address that had standing then is the owner.
			if (!failed && failures == 0) || t.standing.Has(ip, sprayMailbox, since) {
				earned = t.standing.Note(ip, sprayMailbox, at)
			}
		}
		e.lastSeen = now
		findings = strongerCompromise(findings, sprayed)
		t.findingsEmitted += int64(len(findings))
	}()

	if !compromise {
		return nil
	}
	return t.crackLocked(mailCrack{
		ip: ip, account: key, loginAccount: loginAccount, at: at, failures: failures,
		bruteForced: t.perIPThreshold > 0 && failures >= t.perIPThreshold, trusted: trusted, standing: standing, degraded: degraded,
	}, now)
}

// Failure tracking keeps names as typed. A login verdict counts the same
// mailbox names as SMTP, including restored good sources. Caller holds t.mu.
func (t *mailAuthTracker) crackHistory(ip, key string, now time.Time) (failures, outages, successes int, established bool) {
	aliases := t.entries(ip)
	// Most logins have no failures. Avoid expanding their mailbox names.
	if !slices.ContainsFunc(aliases, func(e *mailIPEntry) bool {
		return len(e.failedAccounts) != 0 || len(e.outageAccounts) != 0
	}) {
		return
	}
	cutoff := now.Add(-t.window)
	for _, name := range mailCrackNames(key) {
		for _, e := range aliases {
			failures += countTimesAtOrAfter(e.failedAccounts[name], cutoff)
			outages += countTimesAtOrAfter(e.outageAccounts[name], cutoff)
			successes += countTimesAtOrAfter(e.successAccounts[name], cutoff)
			established = established || e.establishedGood(name, now, t.window)
		}
	}
	return
}

// IMAP keeps the full name when a login is too long for a spray key.
func mailCrackKey(account string) string {
	if key := crackMailbox(account); key != "" {
		return key
	}
	return account
}

// Only expand names that map back to this key. Other hosts accept + and %
// as literal characters, and long or malformed names can share a prefix.
func mailCrackNames(key string) []string {
	names := []string{key}
	if !strings.Contains(key, "@") || len(key) > maxSprayMailboxBytes {
		return names
	}
	if platform.Detect().IsCPanel() {
		names = slices.DeleteFunc(mailboxLoginNames(key), func(name string) bool {
			return name != key && crackMailbox(name) != key
		})
	}
	if dotted := key + "."; crackMailbox(dotted) == key {
		names = append(names, dotted)
	}
	return names
}

// mailCrack is a login after repeated failures on its own mailbox, as the
// tracker that saw it judged it.
type mailCrack struct {
	ip           string
	account      string // tracker key for failures and suppression
	loginAccount string // as logged, for the finding
	at           time.Time
	failures     int
	bruteForced  bool
	trusted      bool // read from a log only the mail service writes
	standing     bool // the address had login standing before the failures
	degraded     bool
	// SMTP has already combined spray trust and IMAP history.
	smtp           bool
	otherMailboxes int
}

// passwordCracked is the crack rule both trackers share: repeated failures
// that the address's logins do not outweigh, from an address that was not
// already using the mailbox.
func passwordCracked(failures, successes int, established bool) bool {
	return failures >= 2 && successes < failures && !established
}

// mailLoginAccount is a login name for display and owner lookup: the local
// part as logged, the domain folded.
func mailLoginAccount(account string) string {
	login := strings.TrimSpace(account)
	if local, _, ok := strings.Cut(login, "@"); ok && local != "" {
		if _, domain, _ := strings.Cut(normalizeMailAuthAccount(account), "@"); domain != "" {
			return local + "@" + domain
		}
	}
	return login
}

// strongerCompromise keeps one compromise finding for a login: its crack
// finding, if any, or its spray verdict.
func strongerCompromise(crack []alert.Finding, sprayed *alert.Finding) []alert.Finding {
	switch {
	case sprayed == nil:
	case len(crack) == 0:
		return []alert.Finding{*sprayed}
	// At equal severity a spray block keeps its own block length.
	case sprayed.Severity > crack[0].Severity || (sprayed.Severity == crack[0].Severity && sprayed.BlockTTL > 0):
		// The spray verdict chooses the block duration, not the weight
		// of the same login's independently observed crack evidence.
		sprayed.BruteForced = crack[0].Severity == alert.Critical && crack[0].BruteForced
		crack[0] = *sprayed
	}
	return crack
}

func (a *mailAccountEntry) quietPeriod(c mailCrack, advisory bool) *time.Time {
	// Untrusted alerts keep their own quiet period, so one never silences a
	// trusted compromise that follows.
	suppressed := &a.compromiseSuppressed
	if !c.trusted {
		suppressed = &a.untrustedCompromiseSuppressed
	}
	if c.bruteForced {
		suppressed = &a.bruteCompromiseSuppressed
		if !c.trusted {
			suppressed = &a.untrustedBruteCompromiseSuppressed
		}
	}
	if advisory {
		suppressed = &a.advisoryCompromiseSuppressed
		if !c.trusted {
			suppressed = &a.untrustedAdvisoryCompromiseSuppressed
		}
	}
	return suppressed
}

// crackLocked withdraws what a crack must not keep and builds its finding,
// or nil in a quiet period. Caller must hold t.mu.
func (t *mailAuthTracker) crackLocked(c mailCrack, now time.Time) []alert.Finding {
	aliases := t.entries(c.ip)
	sprayMailbox := normalizeSprayMailbox(c.account)
	// An address with login standing on the mailbox from before these
	// failures is its owner correcting a saved password: it keeps its trust
	// and the finding stays below the block.
	// A login read from a log any local user can write still alerts, but it
	// must not remove standing or trust that real logins earned.
	names := mailCrackNames(c.account)
	if c.trusted && !c.standing {
		for _, name := range names {
			for _, alias := range aliases {
				delete(alias.goodFirst, name)
				delete(alias.goodLast, name)
			}
			// The owner earns standing again after the password changes.
			t.standing.Revoke(name)
		}
	}
	// Retain the crack in spray memory so later logins cannot restore trust
	// after the shorter per-IP failure window empties.
	if !c.standing && !c.degraded && (c.trusted || t.fileLines) && t.spray != nil {
		t.spray.RevokeTrust(c.ip, sprayMailbox, names[1:]...)
	}
	a, ok := t.accounts[c.account]
	if !ok {
		a = &mailAccountEntry{ips: make(map[string]time.Time)}
		t.accounts[c.account] = a
	}
	// A short login has no account spray history to keep its clock alive.
	a.lastSeen = now
	otherMailboxes := c.otherMailboxes
	if !c.standing && !c.smtp {
		var failuresSince time.Time
		if t.spray != nil {
			failuresSince = t.spray.FirstUntrustedFailure(c.ip)
		}
		otherMailboxes = establishedOtherGoodAccounts(aliases, c.account, now, t.window, failuresSince)
	}
	advisory := c.standing || otherMailboxes >= mailEstablishedSourceAccounts
	suppressed := a.quietPeriod(c, advisory)
	if now.Before(*suppressed) {
		return nil
	}
	*suppressed = now.Add(t.suppression)
	if c.bruteForced && !advisory {
		// A stronger alert also quiets weaker repeats for this mailbox.
		if c.trusted {
			a.compromiseSuppressed = *suppressed
		} else {
			a.untrustedCompromiseSuppressed = *suppressed
		}
	}
	_, compDomain := alert.SplitEmail(c.loginAccount)
	severity := alert.Critical
	message := fmt.Sprintf("Mail account compromise: successful login for %s from %s after recent auth failures",
		c.loginAccount, c.ip)
	details := "Attacker succeeded after repeated failed attempts from the same IP for this mailbox. Rotate password and revoke sessions."
	// An IP with established standing on several other mailboxes is far more
	// likely a shared office or agency device carrying one stale credential
	// than a takeover: real credential attacks come from sources with no
	// legitimate multi-mailbox history on this host. Keep the finding for
	// visibility but downgrade it below the auto-block bar.
	sign := false
	switch {
	case c.standing:
		severity = alert.High
		message += " (address has login standing)"
		details = "This address had login standing on this mailbox before these failures began: trusted logins on more than one day, so this is more likely the owner correcting a saved password than a takeover. Verify with the customer; not auto-blocked and the mailbox is not suspended."
	case advisory:
		severity = alert.High
		message += " (established multi-mailbox source)"
		details = fmt.Sprintf("Source IP holds established successful logins to %d other mailboxes on this host, so this is more likely a shared office or agency device with a stale credential than a takeover. Verify with the customer before acting; not auto-blocked.", otherMailboxes)
	case !c.bruteForced:
		// An owner on a new device who mistypes a few times looks the same:
		// alert and count one sign for the mailbox, but never block.
		severity, sign = alert.High, true
		message = fmt.Sprintf("Possible mail account compromise: successful login for %s from %s after %d failed logins", c.loginAccount, c.ip, c.failures)
		details = "The owner may have mistyped the password. Verify the login with the customer. This finding does not block the address."
	}
	return []alert.Finding{{
		Severity:       severity,
		Check:          "mail_account_compromised",
		Message:        message,
		Details:        details,
		Timestamp:      c.at,
		SourceIP:       c.ip,
		Attribution:    admission.AttributionPeer,
		Domain:         compDomain,
		Mailbox:        c.loginAccount,
		BruteForced:    c.bruteForced,
		CompromiseSign: sign,
	}}
}

// Purge removes stale tracker entries. Good-source-only IPs live until
// mailGoodSourceTTL; failure and short success history uses the detector window.
// Called from a background goroutine every minute.
func (t *mailAuthTracker) Purge() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	activityCutoff := now.Add(-(t.window + t.suppression))
	windowCutoff := now.Add(-t.window)

	goodCutoff := now.Add(-mailGoodSourceTTL)
	slowCutoff := now.Add(-t.slowWindow)
	for k, e := range t.ips {
		e.times = pruneTimes(e.times, windowCutoff)
		e.succ = pruneTimes(e.succ, windowCutoff)
		e.slowTimes = pruneTimes(e.slowTimes, slowCutoff)
		pruneSlowAccounts(e.slowAccounts, slowCutoff)
		if e.slowUnvouched.Before(slowCutoff) {
			e.slowUnvouched = time.Time{}
		}
		pruneMailAccountTimes(e.successAccounts, windowCutoff)
		pruneMailAccountTimes(e.failedAccounts, windowCutoff)
		pruneMailAccountTimes(e.outageAccounts, windowCutoff)
		e.pruneGoodSource(goodCutoff)
		if len(e.times) == 0 && len(e.succ) == 0 && len(e.successAccounts) == 0 &&
			len(e.failedAccounts) == 0 && len(e.outageAccounts) == 0 && len(e.goodLast) == 0 &&
			len(e.slowTimes) == 0 && !e.lastSeen.After(activityCutoff) {
			t.removeEntry(k)
		}
	}
	for k, s := range t.subnets {
		for ip, seen := range s.ips {
			if seen.at.Before(windowCutoff) {
				delete(s.ips, ip)
			}
		}
		if len(s.ips) == 0 && !s.lastSeen.After(activityCutoff) {
			delete(t.subnets, k)
		}
	}
	for k, a := range t.accounts {
		for ip, ts := range a.ips {
			if ts.Before(windowCutoff) {
				delete(a.ips, ip)
			}
		}
		if len(a.ips) == 0 && !a.lastSeen.After(activityCutoff) {
			delete(t.accounts, k)
		}
	}
	t.backendErr = pruneTimes(t.backendErr, windowCutoff)
	if len(t.backendErr) == 0 {
		t.backendErr = nil
	}
}

// enforceMaxTracked evicts the least-recently-seen entries until total tracked
// state is <= 95% of maxTracked. Batch target avoids re-sorting on every
// subsequent insert. Caller must hold t.mu.
// keepIP is the source entry the caller just wrote. It is never evicted:
// dropping the entry a Record is currently accumulating into means a single
// source can never reach its threshold while the table is under pressure, so
// a flood would switch detection off for the very source causing it.
func (t *mailAuthTracker) enforceMaxTracked(keepIP string) {
	total := len(t.ips) + len(t.subnets) + len(t.accounts)
	if total <= t.maxTracked {
		return
	}

	// Evict to 95% of cap so subsequent inserts don't re-trigger the sort.
	target := t.maxTracked * 95 / 100
	now := t.now()

	// Victims are ranked by what they cost to lose, then by age. Account
	// and subnet keys are attacker-chosen (any string after "user=<...>",
	// any /24), so a flood of unique mailbox names used to run one LRU over
	// the IP entries too and evict a source's good-source standing or
	// slow-brute evidence, exactly the state that keeps a legitimate client
	// exempt from auto-block. Accounts go first, then subnets, then sources
	// with no live failures, and sources with in-window failure or
	// slow-brute evidence last.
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

	for i := 0; i < len(victims); i++ {
		if len(t.ips)+len(t.subnets)+len(t.accounts) <= target {
			break
		}
		v := victims[i]
		switch v.kind {
		case "ip":
			t.removeEntry(v.key)
		case "subnet":
			delete(t.subnets, v.key)
		case "account":
			delete(t.accounts, v.key)
		}
	}
}

// Eviction ranks, lowest evicted first.
const (
	evictionRankAccount = iota
	evictionRankSubnet
	evictionRankIdleIP
	evictionRankActiveIP
	evictionRankProtectedIP
)

// evictionRank keeps established legitimate sources and meaningful slow
// evidence behind disposable one-shot failure entries. Otherwise an attacker
// can send one failure from each fresh IP, make every attacker entry "active",
// and evict the older good-source standing that prevents false blocks.
func (e *mailIPEntry) evictionRank(now time.Time, window, slowWindow time.Duration) int {
	for _, last := range e.goodLast {
		if !last.Before(now.Add(-mailGoodSourceTTL)) {
			return evictionRankProtectedIP
		}
	}
	if slowWindow > 0 && countTimesAtOrAfter(e.slowTimes, now.Add(-slowWindow)) > 1 {
		return evictionRankProtectedIP
	}
	if hasTimeAtOrAfter(e.times, now.Add(-window)) {
		return evictionRankActiveIP
	}
	return evictionRankIdleIP
}

func hasTimeAtOrAfter(times []time.Time, cutoff time.Time) bool {
	for _, ts := range times {
		if !ts.Before(cutoff) {
			return true
		}
	}
	return false
}

func countTimesAtOrAfter(times []time.Time, cutoff time.Time) int {
	n := 0
	for _, ts := range times {
		if !ts.Before(cutoff) {
			n++
		}
	}
	return n
}

var (
	dovecotWorkerPrefix = regexp.MustCompile(`^auth-worker(?:\([^()]*\)(?:<[^<>]*>)*)?: `)
	dovecotWorkerConn   = regexp.MustCompile(`^(?:(?:Error|Warning|Fatal|Panic): )?conn unix:auth-worker \(pid=[0-9]+,uid=[0-9]+\): auth-worker<[0-9]+>: `)
)

// isMailAuthBackendError reports whether a dovecot log line shows the auth
// backend itself failing (could not verify ANY credential), as opposed to an
// ordinary wrong-password failure. During such an outage every login fails, so
// these events must drive the degraded gate, not the brute-force counters.
func isMailAuthBackendError(line string) bool {
	if isMailAuthLine(line) {
		return false
	}
	msg := dovecotServiceMessage(line)
	detail, auth := strings.CutPrefix(msg, "auth: ")
	worker := !auth
	if worker {
		prefix := dovecotWorkerPrefix.FindString(msg)
		if prefix == "" {
			return false
		}
		detail = msg[len(prefix):]
		// A login in the worker prefix could itself have closed the prefix.
		if strings.Contains(detail, ")<") {
			return false
		}
		detail = strings.TrimPrefix(detail, dovecotWorkerConn.FindString(detail))
	}
	if strings.HasPrefix(detail, "Info: ") || strings.HasPrefix(detail, "Debug: ") {
		return false
	}
	if isDovecotAuthDiagnostic(detail) {
		_, detail, _ = strings.Cut(detail, ": ")
	}
	detail = authWorkerDetail(detail)
	lowerDetail := strings.ToLower(detail)
	lowerDetail = strings.TrimPrefix(lowerDetail, "error: ")
	lowerDetail = strings.TrimPrefix(lowerDetail, "warning: ")
	if strings.Contains(lowerDetail, "cpdoveauthd.sock") {
		return strings.HasPrefix(lowerDetail, "failed to connect") ||
			strings.HasPrefix(lowerDetail, "socket error") ||
			(strings.HasPrefix(lowerDetail, "connect(") || strings.HasPrefix(lowerDetail, "conn unix:")) &&
				(strings.Contains(lowerDetail, "socket error") || strings.Contains(lowerDetail, "connection refused"))
	}
	if strings.HasPrefix(lowerDetail, "temporary authentication failure") {
		return true
	}
	if !worker {
		return false
	}
	return strings.HasPrefix(lowerDetail, "connection refused") ||
		strings.HasPrefix(lowerDetail, "internal error")
}

func dovecotServiceMessage(line string) string {
	return checks.DovecotServiceMessage(line)
}

// A rejection can quote the login again, complete with an apparent IP
// and diagnostic. Never search the explanation for a better field ending.
func authWorkerDetail(detail string) string {
	const end = "): "
	fields, diagnostic, found := strings.Cut(detail, end)
	if !found {
		return detail
	}
	driver, _, opened := strings.Cut(fields, "(")
	if !opened || !isDovecotAuthRequestName(driver) || strings.Contains(driver, ": ") || strings.TrimSpace(driver) != driver {
		return ""
	}
	tail, after, more := strings.Cut(diagnostic, end)
	if !more {
		return diagnostic
	}
	// A login can itself end in a complete passdb verdict. Only accept
	// that ambiguity when nothing except server fields follows the verdict.
	if strings.Contains(fields, ",") || strings.Contains(after, end) {
		return ""
	}
	for _, verdict := range dovecotRejectionVerdicts {
		client, ok := strings.CutPrefix(tail, strings.TrimPrefix(verdict.suffix, end)+",")
		if !ok {
			continue
		}
		if before, session, hasSession := strings.Cut(client, ",<"); hasSession {
			if _, valid := dovecotSessionField("<" + session); !valid {
				return ""
			}
			client = before
		}
		if net.ParseIP(strings.TrimSuffix(client, ",master")) != nil {
			return after
		}
	}
	return ""
}

// isMailAuthLine returns true for dovecot imap/pop3/managesieve login events.
func isMailAuthLine(line string) bool {
	return checks.DovecotLoginMessage(line) != ""
}

// dovecotLoginSucceeded reports whether a dovecot imap/pop3/managesieve line
// records a successful login. Dovecot emits two success formats depending on
// version and configuration:
//
//	"<proto>-login: Logged in: user=<...>"   (observed on production cPanel)
//	"<proto>-login: Login: user=<...>"        (classic dovecot)
//
// Both the mailbrute compromise detector and the geo new-country detector must
// accept BOTH; keying each consumer off a different single marker left one of
// them silently dead on whichever format the deployment happened to use.
func dovecotLoginSucceeded(line string) bool {
	return checks.DovecotLoginSucceeded(line)
}

// extractMailLoginEvent parses a dovecot login line and returns
// (ip, account, success). Returns empty strings and false on parse failure.
//
// Real dovecot wire format (validated against production logs):
//
//	Success: "imap-login: Logged in: user=<alice@x.ro>, method=PLAIN, rip=..."
//	Failure: "imap-login: Login aborted: ... (auth failed, N attempts ...): user=<...>, method=..., rip=..."
//
// Success is matched via dovecotLoginSucceeded so both dovecot success formats
// count (an earlier version keyed only off "Logged in" and silently skipped
// every classic-format login, which broke RecordSuccess compromise detection).
// The failure marker is "(auth failed" with the opening paren, which
// distinguishes real auth failures from Login-aborted reasons like
// "no auth attempts" or TLS handshake errors.
func (e *AccountExtractor) extractMailLoginEvent(line string) (ip, account string, success bool) {
	switch {
	case dovecotLoginSucceeded(line):
		success = true
	case strings.Contains(line, "(auth failed"):
		success = false
	default:
		return "", "", false
	}

	// Keep the key and its whole-login guarantee on the same config snapshot.
	account = e.Extract(line)

	ip = checks.DovecotRemoteIP(line)

	return ip, account, success
}

// dovecotAttemptsCap bounds how many failures one "Login aborted" line may
// record, so a forged or absurd count cannot flood the tracker.
const dovecotAttemptsCap = 20

// dovecotFailedAttempts returns the number of password attempts a Dovecot
// "Login aborted ... (auth failed, N attempts in S secs)" line reports, or 1
// when the line carries no count. Dovecot writes one such line per
// connection; counting it once let a client that tries many passwords per
// connection stay under every per-IP threshold.
func dovecotFailedAttempts(line string) int {
	const marker = "(auth failed, "
	i := strings.Index(line, marker)
	if i < 0 {
		return 1
	}
	rest := line[i+len(marker):]
	end := strings.IndexByte(rest, ' ')
	if end <= 0 || !strings.HasPrefix(strings.TrimSpace(rest[end:]), "attempts") {
		return 1
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil || n < 1 {
		return 1
	}
	if n > dovecotAttemptsCap {
		return dovecotAttemptsCap
	}
	return n
}

// recordDovecotFailure records one failure per attempt the Dovecot line
// reports and returns every finding those records produced.
func recordDovecotFailure(t *mailAuthTracker, ip, account, line string, mb sprayMailbox, obs alert.Observation) []alert.Finding {
	var findings []alert.Finding
	for i := dovecotFailedAttempts(line); i > 0; i-- {
		findings = append(findings, t.RecordResolvedObserved(ip, account, mb, obs)...)
	}
	return findings
}

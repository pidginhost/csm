package daemon

import (
	"cmp"
	"iter"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
)

// sprayMode says what the spray rules do with a verdict. Evidence and trust
// are recorded in every mode, so trust keeps closing the slow-brute hole even
// with the rules off.
type sprayMode uint8

const (
	sprayOff sprayMode = iota
	sprayObserve
	sprayEnforce
)

func parseSprayMode(s string) sprayMode {
	switch s {
	case "observe":
		return sprayObserve
	case "enforce":
		return sprayEnforce
	}
	return sprayOff
}

type sprayConfig struct {
	Mode             sprayMode
	Window           time.Duration // evidence and trust memory; 0 disables the component
	BreadthMailboxes int           // untrusted mailboxes that block; 0 disables
	MissingNetworks  int           // networks that must try a missing name first; 0 disables
	TrustAge         time.Duration // trust counts only after this age
	Suppression      time.Duration // least gap between verdicts for one IP
	MaxIPs           int           // tracked IP cap
	BlockTTL         time.Duration // length of an enforce mode spray block
	// EpisodeWindow is the longest failure window of the two trackers: how
	// far back a failure still belongs to an address's current episode.
	EpisodeWindow time.Duration
}

// sprayMinTrackedPerTracker is the validated floor of each tracker's
// max_tracked, used when a config that skipped defaults leaves one at 0.
const sprayMinTrackedPerTracker = 1000

// sprayConfigFromThresholds derives the spray settings from the thresholds
// block. Trust ages and verdicts repeat on the slower of the two trackers,
// and the IP cap is their combined capacity. A block length that is unset
// or does not parse takes the default.
func sprayConfigFromThresholds(cfg *config.Config) sprayConfig {
	th := &cfg.Thresholds
	maxTracked := func(n int) int {
		if n <= 0 {
			return sprayMinTrackedPerTracker
		}
		return n
	}
	blockTTL, err := time.ParseDuration(th.MailSprayBlockExpiry)
	if err != nil || blockTTL <= 0 {
		blockTTL, _ = time.ParseDuration(config.DefaultMailSprayBlockExpiry)
	}
	return sprayConfig{
		Mode:             parseSprayMode(th.MailSprayMode),
		Window:           time.Duration(th.MailSprayWindowMin) * time.Minute,
		BreadthMailboxes: th.MailSprayBreadthMailboxes,
		MissingNetworks:  th.MailSprayMissingNetworks,
		TrustAge:         time.Duration(max(th.SMTPBruteForceWindowMin, th.MailBruteForceWindowMin)) * time.Minute,
		Suppression:      time.Duration(max(th.SMTPBruteForceSuppressMin, th.MailBruteForceSuppressMin)) * time.Minute,
		MaxIPs:           maxTracked(th.SMTPBruteForceMaxTracked) + maxTracked(th.MailBruteForceMaxTracked),
		BlockTTL:         blockTTL,
		EpisodeWindow: time.Duration(max(th.SMTPBruteForceWindowMin, th.MailBruteForceWindowMin,
			th.SMTPBruteForceSlowWindowMin, th.MailBruteForceSlowWindowMin)) * time.Minute,
	}
}

type sprayRule string

const (
	sprayRuleMissingMailbox       sprayRule = "missing_mailbox"
	sprayRuleBreadth              sprayRule = "breadth"
	sprayRuleCompromise           sprayRule = "compromise"
	sprayRuleWeakCompromise       sprayRule = "weak_compromise"
	sprayRuleSingleMailboxSuccess sprayRule = "single_mailbox_success"
	sprayRuleRepeat               sprayRule = "repeat"
)

type sprayVerdict struct {
	Rule     sprayRule
	Block    bool          // missing_mailbox, breadth, repeat and compromise, unless downgraded
	Mailbox  string        // the login's mailbox (success rules) or the missing one
	Targets  []string      // untrusted names in memory, sorted; "" is an accountless failure
	Extra    int           // untrusted names beyond Targets
	Networks int           // networks that tried the missing name
	BlockTTL time.Duration // block length of an enforce mode block; 0 is the ordinary length
}

// A simultaneous fast or slow block still applies if the address gains
// standing while the finding waits for dispatch.
func (v *sprayVerdict) breadthOnly(perIPBlock int) bool {
	return perIPBlock < 0 && v.Block && (v.Rule == sprayRuleBreadth || v.Rule == sprayRuleMissingMailbox)
}

// sprayStaleSpread is how long before a login the failures on its mailbox
// must have started for the stale password advisory (4d). A user who
// mistypes and retries within the hour is not news.
const sprayStaleSpread = time.Hour

const (
	maxSprayNamesPerIP         = 16
	maxSprayTrustPerIP         = mailGoodSourceMaxAccountsPerIP
	maxSprayTrustIPsPerMailbox = 64
	maxSprayCorroborationNames = 20000
	maxSprayNetworksPerName    = 50
	maxSprayMarkers            = 50000
)

type sprayFailure struct {
	first time.Time // first failure since the name was last idle for a whole window
	last  time.Time
	count int // failures since first
	// Session and mail readers can lag independently. Compare their log
	// seconds without changing the receipt times used for rate limits.
	logged failurePeriod
	// The brute-force episode can restart while spray history remains.
	episode time.Time
	exist   mailboxExistence
}

type sprayTrust struct{ first, last, goodSince time.Time }

func (t *sprayTrust) refresh(now time.Time) {
	if now.Sub(t.last) > mailGoodSourceTTL {
		t.goodSince = now
	}
	t.last = now
}

type sprayTrustKey struct{ ip, mailbox string }

// sprayIP is the failure evidence of one evidence key (sprayEvidenceKey).
type sprayIP struct {
	failed          map[string]sprayFailure
	weakAlerted     map[string]time.Time   // success mailbox to its last compromise advisory
	revoked         map[string]time.Time   // known cracks cannot earn trust during the window
	sources         map[string]spraySource // verdict cadence by address
	untracked       time.Time              // latest untrusted failure refused at the name cap
	untrackedLogged failurePeriod
	revokedOverflow time.Time // latest crack refused at the name cap; survives release
	verdictAt       time.Time
	observedAt      time.Time // last spray advisory in either mode
	observedNames   int       // untrusted names it listed
	lastSeen        time.Time
}

// spraySource is one address's verdict cadence. Blocks target the address,
// so an IPv6 /64 shares evidence but each of its addresses draws and is
// suppressed from verdicts on its own.
type spraySource struct {
	blockUntil, compromiseUntil time.Time
	advisoryOnly                bool // the last report must not suppress a block after standing is lost
}

func (s spraySource) lapse() time.Time {
	if s.blockUntil.After(s.compromiseUntil) {
		return s.blockUntil
	}
	return s.compromiseUntil
}

// sprayName is the corroboration for one missing mailbox name: which networks
// tried it and when.
type sprayName struct {
	networks map[string]time.Time
	last     time.Time
}

// mailSpray is the long-memory login spray detector shared by the SMTP and
// IMAP/POP trackers. Trackers call it while holding their own lock, so it
// must never call back into a tracker or take any lock but the known
// customers' one, which is a leaf.
//
// Mailbox names are taken as given: callers pass them through
// normalizeSprayMailbox once, at their boundary.
//
// Evidence and trust are two pools, each capped at MaxIPs entries and
// evicted on its own, so a flood of failures cannot evict trust and a flood
// of clean logins (anyone can own a mailbox on a shared host) cannot evict
// evidence. One IP may sit in both. Evidence is kept per IPv4 address and
// per IPv6 /64; trust is kept per address.
type mailSpray struct {
	// probeMu orders probe readings across protocols. Take it before mu.
	// The generation changes under both locks so a delayed writer can
	// check it under mu alone.
	probeMu          sync.Mutex
	backendDown      bool
	outageGeneration uint64

	mu    sync.Mutex
	cfg   sprayConfig
	now   func() time.Time
	ips   map[string]*sprayIP // evidence pool, by sprayEvidenceKey
	names map[string]*sprayName

	// customer reports customer standing (SetCustomerStanding); nil means
	// no address has it. Called under mu: it may take only a leaf lock.
	customer func(ip string) bool

	trust          map[sprayTrustKey]sprayTrust   // trust pool
	trustByIP      map[string]map[string]struct{} // ip to its trusted mailboxes
	trustByMailbox map[string]map[string]struct{} // mailbox to the IPs it trusts
	trustByKey     map[string]map[string]struct{} // evidence key to its IPs holding trust

	// Invalidate short SMTP evidence across outages and disabled periods
	// without walking every address or taking the SMTP lock from here.
	smtpGeneration uint64

	// Block markers: address to the end of its spray block. A failure from
	// the address up to a window past that end is blocked again (rule 5).
	// Kept per address, indexed and capped per evidence key.
	blocks      map[string]time.Time
	blocksByKey map[string]map[string]struct{}

	// Eviction floors of the evidence and corroboration pools, set when a
	// full pool's batch eviction stops before entries over a bar (see
	// sprayEvict). Ranks change with time and config, so Purge, SetConfig
	// and Load clear them.
	ipFloor, nameFloor int

	// Persistence bookkeeping, so a save writes only what changed. full
	// makes the next save rewrite the whole bucket instead: at start, after
	// Load or a reset, and if the bookkeeping outgrows its bound.
	full         bool
	ipChanges    sprayChanges // evidence IPs
	trustChanges sprayChanges // trust IPs
	nameChanges  sprayChanges // corroboration names
	blockChanges sprayChanges // block markers
}

// sprayChanges tracks one kind of saved key: those changed since the last
// save and those the bucket holds.
type sprayChanges struct{ dirty, saved map[string]struct{} }

func newSprayChanges() sprayChanges {
	return sprayChanges{dirty: make(map[string]struct{}), saved: make(map[string]struct{})}
}

func newMailSpray(cfg sprayConfig, now func() time.Time) *mailSpray {
	return &mailSpray{
		cfg:            cfg,
		now:            now,
		ips:            make(map[string]*sprayIP),
		names:          make(map[string]*sprayName),
		trust:          make(map[sprayTrustKey]sprayTrust),
		trustByIP:      make(map[string]map[string]struct{}),
		trustByMailbox: make(map[string]map[string]struct{}),
		trustByKey:     make(map[string]map[string]struct{}),
		blocks:         make(map[string]time.Time),
		blocksByKey:    make(map[string]map[string]struct{}),
		full:           true,
		ipChanges:      newSprayChanges(),
		trustChanges:   newSprayChanges(),
		nameChanges:    newSprayChanges(),
		blockChanges:   newSprayChanges(),
	}
}

// SetConfig applies a reloaded config. Turning the component off drops its
// memory.
func (m *mailSpray) SetConfig(cfg sprayConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	m.ipFloor, m.nameFloor = 0, 0
	if cfg.Window <= 0 {
		m.smtpGeneration++
		clear(m.ips)
		clear(m.names)
		clear(m.trust)
		clear(m.trustByIP)
		clear(m.trustByMailbox)
		clear(m.trustByKey)
		clear(m.blocks)
		clear(m.blocksByKey)
		m.resetChanges()
		return
	}
	m.evictIPs("", m.now())
	m.evictTrust(sprayTrustKey{})
}

// SetCustomerStanding installs the customer standing lookup.
func (m *mailSpray) SetCustomerStanding(fn func(ip string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.customer = fn
}

// Enabled reports whether the component keeps memory: with no window it
// records nothing, so its verdicts say nothing about a login.
func (m *mailSpray) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Window > 0
}

func (m *mailSpray) Mode() sprayMode {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 {
		return sprayOff
	}
	return m.cfg.Mode
}

// Failure records a failed login on a normalised mailbox ("" when the log
// names none) and returns a block verdict for rule 2, rule 3 or, in enforce
// mode, rule 5 (an address blocked for spraying is back).
func (m *mailSpray) Failure(ip, mailbox string, exist mailboxExistence) *sprayVerdict {
	return m.failureInEpisode(ip, mailbox, exist, time.Time{}, 0)
}

// failureInEpisode carries the tracker's episode through the shared memory
// without changing the longer history used by spray verdicts.
func (m *mailSpray) failureInEpisode(ip, mailbox string, exist mailboxExistence, episode time.Time, within time.Duration) *sprayVerdict {
	return m.trackerFailure(ip, mailbox, exist, time.Time{}, episode, within, nil)
}

func (m *mailSpray) trackerFailure(ip, mailbox string, exist mailboxExistence, logged, episode time.Time, within time.Duration, outage *authOutage) *sprayVerdict {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	// The other protocol may have observed an outage after this
	// failure was counted but before it reached the shared memory.
	if m.cfg.Window <= 0 || outage != nil && outage.generation != m.outageGeneration {
		return nil
	}
	if mailbox == "" {
		exist = mailboxExistenceUnknown
	}
	now := m.now()
	key := sprayEvidenceKey(ip)
	e := m.touch(key, now)
	// Rank the current IP after its verdict, including it as an eviction
	// candidate so fresh noise cannot displace stronger evidence.
	defer m.evictIPs(key, now)
	stored := m.recordFailure(e, key, mailbox, exist, now, logged, episode, within)
	networks := 0
	if exist == mailboxMissing {
		networks = m.corroborate(mailbox, ip, now)
	}
	src := e.sources[ip]
	suppressed := now.Before(src.blockUntil)
	if m.cfg.Mode == sprayOff || (suppressed && (m.cfg.Mode == sprayObserve || !src.advisoryOnly)) {
		return nil
	}

	untrusted := m.untrusted(e, key, now)
	if end, ok := m.blocks[ip]; ok && m.cfg.Mode == sprayEnforce && !now.After(end.Add(m.cfg.Window)) {
		src.blockUntil, src.advisoryOnly = now.Add(m.cfg.Suppression), false
		e.setSource(ip, src)
		return m.verdict(e, ip, sprayVerdict{Rule: sprayRuleRepeat, Block: true, Targets: untrusted}, m.isCustomer(ip), now)
	}
	missing := m.cfg.MissingNetworks > 0 && exist == mailboxMissing &&
		networks >= m.cfg.MissingNetworks && m.keyTrustCount(key, "", 1, now) == 0
	broad := m.cfg.BreadthMailboxes > 0 && m.breadth(key, mailbox, stored, untrusted, now)
	if !missing && !broad {
		return nil
	}
	// A customer's address with old saved passwords also fails on several
	// mailboxes, so for it these failures alone are only reported.
	customer := m.isCustomer(ip)
	if customer {
		if !broad {
			return nil
		}
		missing = false
	}
	// Without a block, an IP over the bar keeps failing.
	advisory := customer || m.cfg.Mode == sprayObserve
	if advisory && (suppressed || !e.noteObserved(len(untrusted), now, m.cfg.Window)) {
		return nil
	}
	src.blockUntil, src.advisoryOnly = now.Add(m.cfg.Suppression), advisory
	e.setSource(ip, src)
	v := sprayVerdict{Rule: sprayRuleBreadth, Block: !customer, Targets: untrusted}
	if missing {
		v.Rule, v.Mailbox, v.Networks = sprayRuleMissingMailbox, mailbox, networks
	}
	return m.verdict(e, ip, v, customer, now)
}

// isCustomer reports whether ip has customer standing. Caller holds mu.
func (m *mailSpray) isCustomer(ip string) bool { return m.customer != nil && m.customer(ip) }

// breadth reports whether the key's untrusted names reach the rule 3 bar. A
// name refused at the per-IP cap still counts, and a full IP satisfies any
// bar above the cap.
func (m *mailSpray) breadth(key, mailbox string, stored bool, untrusted []string, now time.Time) bool {
	n := len(untrusted)
	if !stored && !m.excused(key, mailbox, now) {
		n++
	}
	return n >= min(m.cfg.BreadthMailboxes, maxSprayNamesPerIP)
}

// Success records a successful login on a normalised mailbox. clean is true
// when the login earned or refreshed trust. A login that follows failures on
// other untrusted mailboxes earns nothing and may be a compromise, unless
// they all name one mailbox not known to be missing (one stale device) and
// the login's own mailbox did not fail. A login never adds to the evidence
// pool.
func (m *mailSpray) Success(ip, mailbox string) (clean bool, v *sprayVerdict) {
	return m.success(ip, mailbox, true, false)
}

// success still evaluates spray verdicts when the caller's compromise
// detector has refused trust. It must neither earn nor refresh trust then.
func (m *mailSpray) success(ip, mailbox string, learn, standing bool) (clean bool, v *sprayVerdict) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 || mailbox == "" {
		return false, nil
	}
	now := m.now()
	k := sprayTrustKey{ip, mailbox}
	key := sprayEvidenceKey(ip)
	e := m.ips[key]
	if m.agedTrust(ip, mailbox, now) || m.trustPredatesFailures(e, k, key, now) {
		if learn {
			t := m.trust[k]
			t.refresh(now)
			m.trust[k] = t
			m.markTrust(ip)
		}
		return true, nil
	}
	// An IPv6 host rotates its address. A login to a mailbox another
	// address of its /64 holds aged trust on is the same user: clean, and
	// the new address starts trust that ages on its own.
	if m.excused(key, mailbox, now) {
		if e != nil && e.trustRevoked(mailbox, now, m.cfg.Window) {
			return false, nil
		}
		if learn {
			m.recordTrust(k, now)
		}
		return true, nil
	}
	if e != nil {
		m.markIP(key)
	}

	var untrusted []string
	if e != nil {
		untrusted = m.untrusted(e, key, now)
	}
	others, tainted := m.taints(e, mailbox, untrusted, now)
	if !tainted {
		if e != nil && e.trustRevoked(mailbox, now, m.cfg.Window) {
			return false, nil
		}
		// A crack can still warrant the single-mailbox advisory at a
		// second address. Never insert provisional trust: it could evict
		// a clean login or be saved before revocation.
		var hadTrust bool
		if learn {
			hadTrust = m.recordTrust(k, now)
		} else if standing {
			return true, nil
		} else if t, ok := m.trust[k]; ok {
			hadTrust = now.Sub(t.last) <= m.cfg.Window
		}
		// 4d fires once per trust relationship; later logins while the new
		// trust ages are the same user.
		if m.cfg.Mode == sprayOff || hadTrust || e == nil || !e.staleFailures(mailbox, now, m.cfg.Window) {
			return true, nil
		}
		return true, m.verdict(e, ip, sprayVerdict{Rule: sprayRuleSingleMailboxSuccess, Mailbox: mailbox, Targets: []string{mailbox}}, false, now)
	}

	src := e.sources[ip]
	if m.cfg.Mode == sprayOff || now.Before(src.compromiseUntil) {
		return false, nil
	}
	rule, block := sprayRuleWeakCompromise, false
	if slices.ContainsFunc(others, func(n string) bool { return m.corroboratedMissing(e, n, now) }) {
		rule = sprayRuleCompromise
		block = m.keyTrustCount(key, mailbox, mailEstablishedSourceAccounts, now) < mailEstablishedSourceAccounts
	}
	// A polling client logs in every few minutes: an advisory fires once per
	// mailbox per window, not once per suppression period.
	if (rule == sprayRuleWeakCompromise || m.cfg.Mode != sprayEnforce) && !e.noteWeakAlert(mailbox, now, m.cfg.Window) {
		return false, nil
	}
	src.compromiseUntil = now.Add(m.cfg.Suppression)
	e.setSource(ip, src)
	verdict := sprayVerdict{Rule: rule, Block: block, Mailbox: mailbox, Targets: untrusted}
	return false, m.verdict(e, ip, verdict, block && m.isCustomer(ip), now)
}

// taints returns the untrusted names other than the login's own mailbox ("" for
// a login that has none) and whether they make the login suspect. e may be nil.
func (m *mailSpray) taints(e *sprayIP, mailbox string, untrusted []string, now time.Time) (others []string, tainted bool) {
	if e == nil {
		return nil, false
	}
	others = slices.DeleteFunc(slices.Clone(untrusted), func(n string) bool { return mailbox != "" && n == mailbox })
	// One office device with a stale saved password can fail all day on one
	// other mailbox; that alone taints no login to a mailbox that did not
	// fail. A missing name, a failure that names no mailbox, a second
	// mailbox, or failures on the login's own mailbox still do.
	stale := len(untrusted) == 1 && len(others) == 1 && others[0] != "" && e.failed[others[0]].exist != mailboxMissing
	return others, (len(others) > 0 && !stale) || e.hasUntracked(now, m.cfg.Window)
}

// trustPredatesFailures reports whether k holds live trust that began
// before every untrusted failure on another mailbox: a clean login those
// failures came after, so they cannot taint it.
func (m *mailSpray) trustPredatesFailures(e *sprayIP, k sprayTrustKey, key string, now time.Time) bool {
	t, ok := m.trust[k]
	if !ok || now.Sub(t.last) > m.cfg.Window {
		return false
	}
	if e == nil {
		return true
	}
	// A failure refused at the name cap has no first time to compare.
	if e.hasUntracked(now, m.cfg.Window) {
		return false
	}
	for name, f := range e.failed {
		if name != k.mailbox && now.Sub(f.last) <= m.cfg.Window && !f.first.After(t.first) && !m.excused(key, name, now) {
			return false
		}
	}
	return true
}

// RevokeTrust drops trust on a normalised mailbox for every address of the
// IP's evidence key, for a login the caller knows was a guessed password. Remember the crack for the evidence
// window so another login, on either protocol, cannot immediately restore it.
func (m *mailSpray) RevokeTrust(ip, mailbox string, aliases ...string) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sprayEvidenceKey(ip)
	m.dropKeyTrust(key, mailbox)
	for _, alias := range aliases {
		m.dropKeyTrust(key, alias)
	}
	if m.cfg.Window <= 0 {
		return
	}
	now := m.now()
	m.touch(key, now).noteRevoked(mailbox, now, m.cfg.Window)
	m.evictIPs(key, now)
}

// dropKeyTrust drops every address of evidence key's trust on mailbox: a
// crack must not stay excused through a sibling address of the /64.
func (m *mailSpray) dropKeyTrust(key, mailbox string) {
	var ips []string
	for ip := range m.trustByMailbox[mailbox] {
		if _, ok := m.trustByKey[key][ip]; ok {
			ips = append(ips, ip)
		}
	}
	for _, ip := range ips {
		m.dropTrust(sprayTrustKey{ip, mailbox})
	}
}

// ForgetRecentFailures drops the IP's failures since "since": an outage
// starts before it is detected, and its failures are no evidence. A name
// that also failed before keeps only its first failure. Trust, verdicts
// and corroboration stay.
func (m *mailSpray) ForgetRecentFailures(ip string, since time.Time) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sprayEvidenceKey(ip)
	if e := m.ips[key]; e != nil {
		m.forgetRecentFailures(key, e, since)
	}
}

// The first failure after detection may be from any client. Remove recent
// evidence once for the whole backend, including missing-name corroboration.
// Older spray history and repeat-block markers survive.
func (m *mailSpray) forgetOutageFailures(since time.Time) {
	for key, e := range m.ips {
		m.forgetRecentFailures(key, e, since)
	}
	for name, n := range m.names {
		if n.last.Before(since) {
			continue
		}
		n.last = time.Time{}
		for network, at := range n.networks {
			if !at.Before(since) {
				delete(n.networks, network)
			} else if at.After(n.last) {
				n.last = at
			}
		}
		if len(n.networks) == 0 {
			delete(m.names, name)
		}
		m.markName(name)
	}
	m.ipFloor, m.nameFloor = 0, 0
}

func (m *mailSpray) forgetRecentFailures(key string, e *sprayIP, since time.Time) {
	changed := false
	if !e.untracked.IsZero() && !e.untracked.Before(since) {
		e.untracked, e.untrackedLogged = time.Time{}, failurePeriod{}
		changed = true
	}
	for name, f := range e.failed {
		switch {
		case f.last.Before(since):
			continue
		case f.first.Before(since):
			f.last, f.count = f.first, 1
			for f.logged.older != nil {
				f.logged = *f.logged.older
			}
			first := time.Unix(f.logged.First, 0)
			_, exist := f.logged.evidenceAt(first, m.cfg.Window)
			f.logged.MailFailurePeriod = loggedPeriod(first, first, exist)
			f.episode = f.first
			e.failed[name] = f
		default:
			delete(e.failed, name)
		}
		changed = true
	}
	if changed {
		m.markIP(key)
	}
}

// ForgetBlock drops ip's block marker and nothing else, for a self-service
// unban.
func (m *mailSpray) ForgetBlock(ip string) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blocks[ip]; ok {
		m.dropBlock(ip)
	}
}

// Forget drops what an operator release of ip ends: its block marker, its
// verdict cadence and the failure evidence of its evidence key. For IPv6
// that is the whole /64, since evidence kept for the /64 would block the
// released address again on its next failure. Trust and crack records are
// about mailboxes, not the block, and stay, as do the markers and cadence
// of the key's other addresses. An entry left with no records goes at the
// next Purge.
func (m *mailSpray) Forget(ip string) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blocks[ip]; ok {
		m.dropBlock(ip)
	}
	key := sprayEvidenceKey(ip)
	e := m.ips[key]
	if e == nil {
		return
	}
	delete(e.sources, ip)
	e.forgetFailures()
	m.markIP(key)
	// The entry may now rank below the eviction floor.
	m.ipFloor = 0
}

// ForgetAll is Forget for every address, after a firewall flush, and also
// drops corroboration. A flush is rare, so the next save rewrites the
// bucket.
func (m *mailSpray) ForgetAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.ips {
		e.sources = nil
		e.forgetFailures()
	}
	clear(m.names)
	clear(m.blocks)
	clear(m.blocksByKey)
	m.ipFloor, m.nameFloor = 0, 0
	m.resetChanges()
}

// TrustedAll reports whether the IP holds aged trust on every one of the
// normalised mailboxes. An empty list is not trusted.
func (m *mailSpray) TrustedAll(ip string, mailboxes []string) bool {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 || len(mailboxes) == 0 {
		return false
	}
	now := m.now()
	for _, mb := range mailboxes {
		if !m.agedTrust(ip, mb, now) {
			return false
		}
	}
	return true
}

// A probe or log diagnostic may be the only sign of an outage between
// attempts. Invalidate the rate counters and spray evidence along with
// the SMTP guesses, as for a failed login that sees the outage.
func (m *mailSpray) resetSMTPCracks() {
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	m.beginOutage(m.now(), 0)
}

// Like trackerFailure, reject a failure that waited on standing while the
// other reader observed an outage. A login reads the current generation.
func (m *mailSpray) smtpHistory(failure *authOutage) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.smtpGeneration, m.cfg.Window > 0 && (failure == nil || failure.generation == m.outageGeneration)
}

// smtpGoodSource combines the exact address's spray trust and restored
// IMAP history. Both pools can hold the same mailbox under different names.
// The caller holds the IMAP lock while reading its entries.
func (m *mailSpray) smtpGoodSource(ip, mailbox string, window time.Duration, entries []*mailIPEntry) (bool, int) {
	ip = sprayAddr(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	// A known client can send many messages. Its exact login needs
	// neither a scan of all its mailboxes nor any spray evidence.
	if t, ok := m.trust[sprayTrustKey{ip, mailbox}]; ok && !t.last.After(now) &&
		now.Sub(t.last) <= min(m.cfg.Window, mailGoodSourceTTL) && now.Sub(sprayLatest(t.first, t.goodSince)) >= window {
		return true, 0
	}
	first := m.firstUntrustedFailure(sprayEvidenceKey(ip), now)
	others := make(map[string]struct{})
	established := false
	note := func(name string, began, last time.Time) {
		if now.Sub(began) < window || now.Sub(last) > mailGoodSourceTTL || last.After(now) {
			return
		}
		key := crackMailbox(name)
		if key == mailbox {
			established = true
		} else if key != "" && (first.IsZero() || began.Before(first)) {
			others[key] = struct{}{}
		}
	}
	for mb := range m.trustByIP[ip] {
		t := m.trust[sprayTrustKey{ip, mb}]
		if now.Sub(t.last) <= m.cfg.Window {
			note(mb, sprayLatest(t.first, t.goodSince), t.last)
		}
	}
	for _, e := range entries {
		for name, last := range e.goodLast {
			note(name, e.goodFirst[name], last)
		}
	}
	return established, len(others)
}

// FailedOn reports whether the address's evidence key failed on the
// normalised mailbox, with no mailbox named, or past the name cap, within
// the longer of within and the trackers' episode window, and the earliest
// start of the active episodes. Both trackers record failures here, so either
// can see a failure the other protocol logged.
func (m *mailSpray) FailedOn(ip, mailbox string, within time.Duration) (bool, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 {
		return false, time.Time{}
	}
	e := m.ips[sprayEvidenceKey(sprayAddr(ip))]
	if e == nil {
		return false, time.Time{}
	}
	return e.failedOn(m.now(), max(within, m.cfg.EpisodeWindow), mailbox)
}

func (e *sprayIP) failedOn(now time.Time, window time.Duration, names ...string) (bool, time.Time) {
	since := now.Add(-window)
	failed, first := false, time.Time{}
	for name, f := range e.failed {
		if !f.last.Before(since) {
			failed = failed || name == "" || slices.Contains(names, name)
			if first.IsZero() || f.episode.Before(first) {
				first = f.episode
			}
		}
	}
	// A failure refused at the name cap has no start: take the window's.
	if e.hasUntracked(now, window) {
		failed = true
		if first.IsZero() || since.Before(first) {
			first = since
		}
	}
	return failed, first
}

// FirstUntrustedFailure returns the start of the address's active untrusted
// failures. Trust earned beside one stale mailbox vouches for its own login,
// but cannot establish the source as legitimate for an attack already underway.
func (m *mailSpray) FirstUntrustedFailure(ip string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.firstUntrustedFailure(sprayEvidenceKey(sprayAddr(ip)), m.now())
}

// Purge drops expired evidence and trust, retaining failures through the
// tracker window too so a shorter spray window cannot bypass standing's gate.
func (m *mailSpray) Purge() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 {
		return
	}
	m.ipFloor, m.nameFloor = 0, 0
	cutoff := m.now().Add(-m.cfg.Window)
	failureCutoff := m.now().Add(-max(m.cfg.Window, m.cfg.EpisodeWindow))
	for ip, e := range m.ips {
		records := len(e.failed) + len(e.weakAlerted) + len(e.revoked)
		e.pruneFailed(failureCutoff)
		maps.DeleteFunc(e.weakAlerted, func(_ string, at time.Time) bool { return at.Before(cutoff) })
		maps.DeleteFunc(e.revoked, func(_ string, at time.Time) bool { return at.Before(cutoff) })
		if !e.untracked.IsZero() && e.untracked.Before(failureCutoff) {
			e.untracked, e.untrackedLogged = time.Time{}, failurePeriod{}
			records++
		}
		if !e.revokedOverflow.IsZero() && e.revokedOverflow.Before(cutoff) {
			e.revokedOverflow = time.Time{}
			records++
		}
		changed := records != len(e.failed)+len(e.weakAlerted)+len(e.revoked)
		// ForgetRecentFailures can leave an entry with no records, so an
		// entry dropped here may not have changed in this pass.
		if len(e.failed) == 0 && e.untracked.IsZero() && e.revokedOverflow.IsZero() && len(e.weakAlerted) == 0 && len(e.revoked) == 0 {
			delete(m.ips, ip)
			changed = true
		}
		if changed {
			m.markIP(ip)
		}
	}
	for k, t := range m.trust {
		if t.last.Before(cutoff) {
			m.dropTrust(k)
		}
	}
	for name, n := range m.names {
		networks := len(n.networks)
		maps.DeleteFunc(n.networks, func(_ string, ts time.Time) bool { return ts.Before(cutoff) })
		if len(n.networks) == 0 {
			delete(m.names, name)
		}
		if len(n.networks) != networks {
			m.markName(name)
		}
	}
	for ip, end := range m.blocks {
		if end.Before(cutoff) {
			m.dropBlock(ip)
		}
	}
}

// Size returns the number of IPs in the evidence pool.
func (m *mailSpray) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.ips)
}

// TrustSize returns the number of (IP, mailbox) records in the trust pool.
func (m *mailSpray) TrustSize() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.trust)
}

// Export returns a copy of the whole memory.
func (m *mailSpray) Export() store.MailSprayState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exportAll()
}

// ExportChanges returns what changed since the last save and starts a new
// change set. full reports that the save must replace the whole bucket; Put
// then holds the whole memory. Only changed entries are copied under the
// lock otherwise. A caller whose save fails hands the delta to RetryChanges.
func (m *mailSpray) ExportChanges() (d store.MailSprayDelta, full bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.full {
		m.full = false
		m.ipChanges.saveAll(maps.Keys(m.ips))
		m.trustChanges.saveAll(maps.Keys(m.trustByIP))
		m.nameChanges.saveAll(maps.Keys(m.names))
		m.blockChanges.saveAll(maps.Keys(m.blocks))
		return store.MailSprayDelta{Put: m.exportAll()}, true
	}
	d.Put = store.MailSprayState{
		IPs:      make(map[string]store.MailSprayIP, len(m.ipChanges.dirty)),
		Trust:    make(map[string]map[string]store.GoodSourcePair, len(m.trustChanges.dirty)),
		Networks: make(map[string]map[string]time.Time, len(m.nameChanges.dirty)),
		Blocked:  make(map[string]time.Time, len(m.blockChanges.dirty)),
	}
	d.DeleteIPs = m.ipChanges.export(func(ip string) bool {
		e := m.ips[ip]
		if e != nil {
			d.Put.IPs[ip] = exportSprayIP(e)
		}
		return e != nil
	})
	d.DeleteTrust = m.trustChanges.export(func(ip string) bool {
		if len(m.trustByIP[ip]) == 0 {
			return false
		}
		d.Put.Trust[ip] = m.exportTrust(ip)
		return true
	})
	d.DeleteNames = m.nameChanges.export(func(name string) bool {
		n := m.names[name]
		if n != nil {
			d.Put.Networks[name] = maps.Clone(n.networks)
		}
		return n != nil
	})
	d.DeleteBlocked = m.blockChanges.export(func(ip string) bool {
		end, ok := m.blocks[ip]
		if ok {
			d.Put.Blocked[ip] = end
		}
		return ok
	})
	return d, false
}

// RetryChanges takes back the changes of a failed save, so the next save
// writes those keys again with their values at that time.
func (m *mailSpray) RetryChanges(d store.MailSprayDelta, full bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.full {
		return
	}
	if full {
		m.resetChanges()
		return
	}
	for _, k := range []struct {
		changes sprayChanges
		puts    iter.Seq[string]
		deletes []string
		mark    func(string)
	}{
		{m.ipChanges, maps.Keys(d.Put.IPs), d.DeleteIPs, m.markIP},
		{m.trustChanges, maps.Keys(d.Put.Trust), d.DeleteTrust, m.markTrust},
		{m.nameChanges, maps.Keys(d.Put.Networks), d.DeleteNames, m.markName},
		{m.blockChanges, maps.Keys(d.Put.Blocked), d.DeleteBlocked, m.markBlock},
	} {
		// The deletes did not happen: the bucket still holds those keys.
		for _, key := range k.deletes {
			k.changes.saved[key] = struct{}{}
			k.mark(key)
			if m.full {
				return
			}
		}
		for key := range k.puts {
			k.mark(key)
			if m.full {
				return
			}
		}
	}
}

func (m *mailSpray) markIP(ip string) {
	m.mark(m.ipChanges, ip, m.ips[ip] != nil, m.cfg.MaxIPs)
}

func (m *mailSpray) markTrust(ip string) {
	m.mark(m.trustChanges, ip, len(m.trustByIP[ip]) > 0, m.cfg.MaxIPs)
}

func (m *mailSpray) markName(name string) {
	m.mark(m.nameChanges, name, m.names[name] != nil, maxSprayCorroborationNames)
}

func (m *mailSpray) markBlock(ip string) {
	_, live := m.blocks[ip]
	m.mark(m.blockChanges, ip, live, maxSprayMarkers)
}

// mark records that key changed; live says whether memory still holds it.
// A key gone from memory that the bucket never held needs no delete, so it
// leaves the change set: attacker churn of short-lived entries cannot grow
// the set or force a rewrite of idle entries. The sets stay within the pool
// plus the bucket while saves succeed; saves that keep failing can grow
// them, so past twice the pool the next save rewrites the bucket instead.
func (m *mailSpray) mark(c sprayChanges, key string, live bool, pool int) {
	if m.full {
		return
	}
	if _, saved := c.saved[key]; live || saved {
		c.dirty[key] = struct{}{}
	} else {
		delete(c.dirty, key)
	}
	if len(c.dirty) > 2*pool || len(c.saved) > 2*pool {
		m.resetChanges()
	}
}

func (m *mailSpray) resetChanges() {
	m.full = true
	for _, c := range []sprayChanges{m.ipChanges, m.trustChanges, m.nameChanges, m.blockChanges} {
		clear(c.dirty)
		clear(c.saved)
	}
}

// saveAll records a full save of keys.
func (c sprayChanges) saveAll(keys iter.Seq[string]) {
	clear(c.dirty)
	clear(c.saved)
	for k := range keys {
		c.saved[k] = struct{}{}
	}
}

// export hands each changed key to put, which copies a key memory still
// holds and reports whether it did. It returns the keys to delete and
// records them as saved or gone, assuming the save succeeds.
func (c sprayChanges) export(put func(string) bool) (deletes []string) {
	for k := range c.dirty {
		if put(k) {
			c.saved[k] = struct{}{}
		} else {
			deletes = append(deletes, k)
			delete(c.saved, k)
		}
	}
	clear(c.dirty)
	return deletes
}

func (m *mailSpray) exportAll() store.MailSprayState {
	st := store.MailSprayState{
		IPs:      make(map[string]store.MailSprayIP, len(m.ips)),
		Trust:    make(map[string]map[string]store.GoodSourcePair, len(m.trustByIP)),
		Networks: make(map[string]map[string]time.Time, len(m.names)),
		Blocked:  maps.Clone(m.blocks),
	}
	for ip, e := range m.ips {
		st.IPs[ip] = exportSprayIP(e)
	}
	for ip := range m.trustByIP {
		st.Trust[ip] = m.exportTrust(ip)
	}
	for name, n := range m.names {
		st.Networks[name] = maps.Clone(n.networks)
	}
	return st
}

func exportSprayIP(e *sprayIP) store.MailSprayIP {
	s := store.MailSprayIP{
		Untracked:       e.untracked,
		UntrackedLogged: e.untrackedLogged.export(e.untracked, e.untracked, mailboxExistenceUnknown),
		RevokedOverflow: e.revokedOverflow,
		VerdictAt:       e.verdictAt,
		ObservedAt:      e.observedAt,
		ObservedNames:   e.observedNames,
		LastSeen:        e.lastSeen,
	}
	if len(e.failed) > 0 {
		s.Failed = make(map[string]store.MailSprayFailure, len(e.failed))
		for name, f := range e.failed {
			row := store.MailSprayFailure{First: f.first, Last: f.last, Count: f.count, Exist: uint8(f.exist)}
			row.Logged = f.logged.export(f.first, f.last, f.exist)
			// An absent episode starts at First; only a distinct cutoff
			// needs another timestamp in each persisted failure.
			if !f.episode.Equal(f.first) {
				row.EpisodeStart = f.episode
			}
			s.Failed[name] = row
		}
	}
	if len(e.weakAlerted) > 0 {
		s.WeakAlerted = maps.Clone(e.weakAlerted)
	}
	if len(e.revoked) > 0 {
		s.Revoked = maps.Clone(e.revoked)
	}
	if len(e.sources) > 0 {
		s.Sources = make(map[string]store.MailSpraySource, len(e.sources))
		for ip, src := range e.sources {
			s.Sources[ip] = store.MailSpraySource{SuppressedUntil: src.blockUntil, AdvisoryOnly: src.advisoryOnly, CompromiseUntil: src.compromiseUntil}
		}
	}
	return s
}

func (m *mailSpray) exportTrust(ip string) map[string]store.GoodSourcePair {
	out := make(map[string]store.GoodSourcePair, len(m.trustByIP[ip]))
	for mb := range m.trustByIP[ip] {
		t := m.trust[sprayTrustKey{ip, mb}]
		out[mb] = store.GoodSourcePair{First: t.first, Last: t.last, GoodSince: t.goodSince}
	}
	return out
}

// Load replaces memory before log readers start. The reader visits trust before evidence
// so name eviction can prefer untrusted failures. Each pool is capped during
// replay, rather than after allocating a copy of an untrusted bucket.
func (m *mailSpray) Load(read func(func(store.MailSprayState)) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Window <= 0 {
		return nil
	}
	now := m.now()
	cutoff := now.Add(-m.cfg.Window)
	clear(m.ips)
	clear(m.names)
	clear(m.trust)
	clear(m.trustByIP)
	clear(m.trustByMailbox)
	clear(m.trustByKey)
	clear(m.blocks)
	clear(m.blocksByKey)
	// Entries load with no newcomer to check against the eviction floors,
	// so a floor a load batch sets may not hold once it is done.
	defer func() { m.ipFloor, m.nameFloor = 0, 0 }()
	// The bucket may hold entries this load dropped: rewrite it whole.
	m.resetChanges()
	return read(func(st store.MailSprayState) {
		for saved, mbs := range st.Trust {
			if !sprayValidIP(saved) {
				continue
			}
			ip := sprayAddr(saved)
			for mb, p := range mbs {
				mb = strings.Clone(normalizeSprayMailbox(mb))
				if mb == "" || p.First.After(now) || p.Last.After(now) ||
					!validGoodSourceTimes(goodSourceTimes{First: p.First, Last: p.Last}, cutoff) {
					continue
				}
				m.loadTrust(sprayTrustKey{ip, mb}, sprayTrust{first: p.First, last: p.Last, goodSince: sprayNotAfter(p.GoodSince, p.Last)})
			}
		}
		for saved, s := range st.IPs {
			key := sprayLoadEvidenceKey(saved)
			if key == "" {
				continue
			}
			if e := m.loadIP(m.ips[key], key, s, cutoff, now); e != nil {
				m.ips[key] = e
				m.evictIPs("", now)
			}
		}
		for name, nets := range st.Networks {
			name = strings.Clone(normalizeSprayMailbox(name))
			if name == "" {
				continue
			}
			n := m.names[name]
			if n == nil {
				n = &sprayName{networks: make(map[string]time.Time)}
			}
			for key, at := range nets {
				// A future observation cannot corroborate a real failure now.
				if key = sprayLoadNetwork(key); key == "" || at.Before(cutoff) || at.After(now) {
					continue
				}
				sprayKeepLatest(n.networks, key, at, maxSprayNetworksPerName)
				if at.After(n.last) {
					n.last = at
				}
			}
			if len(n.networks) > 0 {
				m.names[name] = n
				m.evictNames("", now)
			}
		}
		// A block cannot end later than one starting now would.
		for saved, end := range st.Blocked {
			if !sprayValidIP(saved) || end.Before(cutoff) {
				continue
			}
			ip := sprayAddr(saved)
			m.noteBlock(ip, sprayLatest(m.blocks[ip], sprayNotAfter(end, now.Add(m.cfg.BlockTTL))))
		}
	})
}

// loadTrust keeps the most recent relationships even when disk key order
// differs from login order. Live addTrust always receives the latest login.
func (m *mailSpray) loadTrust(k sprayTrustKey, t sprayTrust) {
	if old, ok := m.trust[k]; ok {
		t.first = sprayNotAfter(t.first, old.first)
		t.goodSince = sprayLatest(t.goodSince, old.goodSince)
		if old.last.After(t.last) {
			t.last = old.last
		}
		m.trust[k] = t
		return
	}
	if mbs := m.trustByIP[k.ip]; len(mbs) >= maxSprayTrustPerIP {
		oldest := m.oldestTrust(mbs, func(mb string) sprayTrustKey { return sprayTrustKey{k.ip, mb} })
		if t.last.Before(m.trust[oldest].last) {
			return
		}
	}
	if ips := m.trustByMailbox[k.mailbox]; len(ips) >= maxSprayTrustIPsPerMailbox {
		oldest := m.oldestTrust(ips, func(ip string) sprayTrustKey { return sprayTrustKey{ip, k.mailbox} })
		if t.last.Before(m.trust[oldest].last) {
			return
		}
	}
	m.addTrust(k, t)
	m.evictTrust(sprayTrustKey{})
}

// loadIP merges one saved entry into the evidence of key, e (nil when there
// is none yet), and returns it, or nil when nothing is left in the window, as
// Purge would drop it. Damaged times and counts are repaired toward weaker
// evidence.
func (m *mailSpray) loadIP(e *sprayIP, key string, s store.MailSprayIP, cutoff, now time.Time) *sprayIP {
	if e == nil {
		e = &sprayIP{}
	}
	e.verdictAt = sprayLatest(e.verdictAt, sprayNotAfter(s.VerdictAt, now))
	e.lastSeen = sprayLatest(e.lastSeen, sprayNotAfter(s.LastSeen, now))
	failureCutoff := now.Add(-max(m.cfg.Window, m.cfg.EpisodeWindow))
	if u := sprayNotAfter(s.Untracked, now); !u.Before(failureCutoff) {
		e.untracked = sprayLatest(e.untracked, u)
		e.untrackedLogged.merge(m.loadPeriods(s.UntrackedLogged, u, u, mailboxExistenceUnknown), m.failureGapSeconds())
	}
	if r := sprayNotAfter(s.RevokedOverflow, now); !r.Before(cutoff) {
		e.revokedOverflow = sprayLatest(e.revokedOverflow, r)
	}
	if o := sprayNotAfter(s.ObservedAt, now); !o.Before(cutoff) {
		// When old IPv6 address keys merge, compare new evidence to
		// the most recent report, even if an older one named more.
		n := min(max(s.ObservedNames, 0), maxSprayNamesPerIP)
		if o.After(e.observedAt) || (o.Equal(e.observedAt) && n > e.observedNames) {
			e.observedAt, e.observedNames = o, n
		}
	}
	limit := now.Add(m.cfg.Suppression)
	for addr, saved := range s.Sources {
		if !sprayValidIP(addr) || sprayEvidenceKey(addr) != key {
			continue
		}
		ip := sprayAddr(addr)
		src := e.sources[ip]
		until := sprayNotAfter(saved.SuppressedUntil, limit)
		if until.After(src.blockUntil) || (until.Equal(src.blockUntil) && !saved.AdvisoryOnly) {
			src.blockUntil, src.advisoryOnly = until, saved.AdvisoryOnly
		}
		src.compromiseUntil = sprayLatest(src.compromiseUntil, sprayNotAfter(saved.CompromiseUntil, limit))
		e.setSource(ip, src)
	}
	// Revoke before choosing failures at the name cap, including revocations
	// whose names will be represented only by the overflow marker.
	for mb, at := range s.Revoked {
		mb = strings.Clone(normalizeSprayMailbox(mb))
		at = sprayNotAfter(at, now)
		if mb == "" || at.Before(cutoff) {
			continue
		}
		m.dropKeyTrust(key, mb)
		if old := e.revoked[mb]; old.After(at) {
			at = old
		}
		e.noteRevoked(mb, at, m.cfg.Window)
	}
	for name, f := range s.Failed {
		last := sprayNotAfter(f.Last, now)
		if last.Before(failureCutoff) {
			continue
		}
		first := sprayNotAfter(f.First, now)
		if first.IsZero() || first.After(last) {
			first = last
		}
		episode := f.EpisodeStart
		if episode.IsZero() || episode.After(last) {
			episode = first
		}
		exist := mailboxExistence(f.Exist)
		if exist > mailboxMissing {
			exist = mailboxExistenceUnknown
		}
		logged := m.loadPeriods(f.Logged, first, last, exist)
		count := max(f.Count, 1)
		name = strings.Clone(normalizeSprayMailbox(name))
		if cur, ok := e.failed[name]; ok {
			episode = cur.mergeEpisode(episode, last, m.episodeWindow(0))
			first = sprayNotAfter(first, cur.first)
			logged.merge(cur.logged, m.failureGapSeconds())
			if cur.last.After(last) {
				last = cur.last
			}
			count = max(count, cur.count)
			exist = foldObservedExistence(exist, cur.exist)
		}
		if _, ok := e.failed[name]; !ok && !m.roomForName(e, key, name, last, now, logged) {
			continue
		}
		if e.failed == nil {
			e.failed = make(map[string]sprayFailure)
		}
		e.failed[name] = sprayFailure{first: first, last: last, count: count, exist: exist, episode: episode, logged: logged}
	}
	for mb, at := range s.WeakAlerted {
		mb = strings.Clone(normalizeSprayMailbox(mb))
		at = sprayNotAfter(at, now)
		if mb == "" || at.Before(cutoff) {
			continue
		}
		if e.weakAlerted == nil {
			e.weakAlerted = make(map[string]time.Time)
		}
		sprayKeepLatest(e.weakAlerted, mb, at, maxSprayNamesPerIP)
	}
	if len(e.failed) == 0 && e.untracked.IsZero() && e.revokedOverflow.IsZero() && len(e.weakAlerted) == 0 && len(e.revoked) == 0 {
		return nil
	}
	return e
}

// sprayKeepLatest merges a timestamp without retaining an unbounded map or
// letting an older disk entry displace newer evidence at the cap.
func sprayKeepLatest(dst map[string]time.Time, key string, at time.Time, limit int) {
	if old, ok := dst[key]; ok {
		if at.After(old) {
			dst[key] = at
		}
		return
	}
	if len(dst) >= limit {
		oldest := ""
		for k, t := range dst {
			if oldest == "" || t.Before(dst[oldest]) {
				oldest = k
			}
		}
		if at.Before(dst[oldest]) {
			return
		}
		delete(dst, oldest)
	}
	dst[key] = at
}

// sprayLoadNetwork accepts only a key sprayNetworkKey could have made.
func sprayLoadNetwork(key string) string {
	p, err := netip.ParsePrefix(key)
	if err != nil || sprayNetworkKey(p.Addr().String()) != key {
		return ""
	}
	return key
}

// sprayLoadEvidenceKey returns the evidence key a saved one belongs to.
// Older state keyed IPv6 evidence by address, which folds into the /64. A
// key that is neither an address nor a /64 sprayEvidenceKey could have made
// returns "".
func sprayLoadEvidenceKey(saved string) string {
	if a, err := netip.ParseAddr(saved); err == nil {
		if a.Zone() != "" {
			return ""
		}
		return sprayEvidenceKey(saved)
	}
	p, err := netip.ParsePrefix(saved)
	if err != nil || sprayEvidenceKey(p.Addr().String()) != saved {
		return ""
	}
	return saved
}

func sprayLatest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func sprayValidIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Zone() == ""
}

func sprayNotAfter(t, limit time.Time) time.Time {
	if t.After(limit) {
		return limit
	}
	return t
}

// JSON can escape every mailbox byte into six bytes. The largest live
// record is one IP's trust map; allow its timestamps and field names too.
const maxSprayEntryBytes = max(maxSprayTrustPerIP, 3*maxSprayNamesPerIP, maxSprayNetworksPerName)*(6*maxSprayMailboxBytes+256) + 512

// mailSprayPersistTicks is how many one-minute purge ticks pass between
// saves of the spray memory, which is far larger than good-source standing.
const mailSprayPersistTicks = 5

// loadMailSpray seeds the spray memory before the log readers start.
func (d *Daemon) loadMailSpray() {
	sdb := store.Global()
	if d.mailSpray == nil || sdb == nil {
		return
	}
	if err := d.mailSpray.Load(func(visit func(store.MailSprayState)) error {
		return sdb.LoadMailSpray(maxSprayEntryBytes, visit)
	}); err != nil {
		csmlog.Warn("mail spray memory load failed", "err", err)
	}
}

// persistMailSpray saves the spray memory so a restart keeps it: the whole
// memory the first time, then only what changed.
func (d *Daemon) persistMailSpray() {
	sdb := store.Global()
	if d.mailSpray == nil || sdb == nil {
		return
	}
	delta, full := d.mailSpray.ExportChanges()
	var err error
	switch {
	case full:
		err = sdb.SaveMailSpray(delta.Put)
	case !delta.Empty():
		err = sdb.ApplyMailSprayDelta(delta)
	}
	if err != nil {
		d.mailSpray.RetryChanges(delta, full)
		csmlog.Warn("mail spray memory persistence failed", "err", err)
	}
}

// firewallReleased is the firewall's release hook. It runs with the
// firewall lock released, and each lock here is taken alone. A self-service
// unban drops only the address's re-block marker so the unban sticks; its
// failure history and per-IP counts stay, so renewed spraying is blocked
// again on the usual rules. Every other release is an operator release.
// Either kind of release of one address also lifts Stalwart's own ban of it.
func (d *Daemon) firewallReleased(ip string, kind firewall.ReleaseKind) {
	if a, err := netip.ParseAddr(ip); err == nil && d.stalwartUnban != nil {
		d.stalwartUnban.add(a.Unmap().String())
	}
	if kind != firewall.ReleaseUnban {
		d.operatorReleased(ip)
		return
	}
	if d.mailSpray != nil {
		d.mailSpray.ForgetBlock(ip)
	}
	if d.fileMailSpray != nil {
		d.fileMailSpray.ForgetBlock(ip)
	}
}

// operatorReleased ends the spray history of an address an operator
// unblocked, allowed or released by undo, or of every address after a
// flush ("").
func (d *Daemon) operatorReleased(ip string) {
	for _, m := range []*mailSpray{d.mailSpray, d.fileMailSpray} {
		if m == nil {
			continue
		}
		if ip == "" {
			m.ForgetAll()
		} else {
			m.Forget(ip)
		}
	}
	for _, t := range []*smtpAuthTracker{d.smtpAuthTracker, d.fileSMTPAuthTracker} {
		if t != nil {
			t.Forget(ip)
		}
	}
	if d.mailAuthTracker != nil {
		d.mailAuthTracker.Forget(ip)
	}
}

// sprayEvidenceKey is the evidence entry a source's failures go to: the
// address for IPv4 (IPv4-mapped included) and the /64 for IPv6, since one
// IPv6 host can rotate through its /64. Trust and blocks stay per address.
func sprayEvidenceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// sprayAddr is the one spelling of an address that its marker, verdict
// cadence and trust are kept under, so every spelling of it shares them:
// IPv4-mapped IPv6 as IPv4, IPv6 lower case and compressed. An ip that
// does not parse is kept as given.
func sprayAddr(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return a.Unmap().String()
}

// sprayNetworkKey is the network a source counts as for corroboration: the
// IPv4 /16 (IPv4-mapped included) or the IPv6 /32. "" if ip does not parse.
func sprayNetworkKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is4() {
		bits = 16
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// The helpers below run with m.mu held.

func (m *mailSpray) touch(ip string, now time.Time) *sprayIP {
	e := m.ips[ip]
	if e == nil {
		e = &sprayIP{}
		m.ips[ip] = e
	}
	e.lastSeen = sprayLatest(e.lastSeen, now)
	m.markIP(ip)
	return e
}

// recordFailure keeps untrusted names ahead of stale-password noise. When
// no name fits, retain its time so losing the name cannot earn new trust.
func (m *mailSpray) recordFailure(e *sprayIP, key, name string, exist mailboxExistence, now, logged, episode time.Time, within time.Duration) bool {
	if logged.IsZero() || logged.After(now) {
		logged = now
	}
	stamp := failurePeriod{MailFailurePeriod: loggedPeriod(logged, logged, exist)}
	f, ok := e.failed[name]
	if !ok && !m.roomForName(e, key, name, now, now, stamp) {
		return false
	}
	if episode.IsZero() {
		episode = now
	}
	window := m.episodeWindow(within)
	if ok {
		episode = f.mergeEpisode(episode, now, window)
	}
	if !ok || now.Sub(f.last) > m.cfg.Window {
		// A shorter spray window resets the count while a delayed
		// session can still fall within the earlier failure episode.
		if ok && now.Sub(f.last) <= window {
			stamp.merge(f.logged, m.failureGapSeconds())
		}
		f = sprayFailure{first: now, logged: stamp}
	} else {
		f.logged.add(stamp.MailFailurePeriod, m.failureGapSeconds())
	}
	// Replay can visit the previous spray window after the current
	// one. Keep its log time without extending the current count.
	if f.first.Sub(now) <= m.cfg.Window {
		f.first = sprayNotAfter(f.first, now)
		f.last = sprayLatest(f.last, now)
		f.exist = foldObservedExistence(f.exist, exist)
		if f.count < math.MaxInt {
			f.count++
		}
	}
	f.episode = episode
	if e.failed == nil {
		e.failed = make(map[string]sprayFailure)
	}
	e.failed[name] = f
	return true
}

// Replay and loading saved addresses of one IPv6 network can both
// deliver the older episode last. Keep the newest or join overlapping ones.
func (f *sprayFailure) mergeEpisode(start, last time.Time, window time.Duration) time.Time {
	if start.Sub(f.last) > window {
		return start
	}
	if f.episode.Sub(last) > window {
		return f.episode
	}
	return sprayNotAfter(start, f.episode)
}

func (m *mailSpray) episodeWindow(within time.Duration) time.Duration {
	if window := max(within, m.cfg.EpisodeWindow); window > 0 {
		return window
	}
	return m.cfg.Window
}

// roomForName makes room in e.failed for a new name that failed at "at",
// dropping aged-trust names first. With no room it reports false, and an
// untrusted name leaves its time in untracked.
func (m *mailSpray) roomForName(e *sprayIP, key, name string, at, now time.Time, logged failurePeriod) bool {
	if len(e.failed) < maxSprayNamesPerIP {
		return true
	}
	e.pruneFailed(now.Add(-max(m.cfg.Window, m.cfg.EpisodeWindow)))
	if len(e.failed) >= maxSprayNamesPerIP {
		oldest := ""
		for mb, failure := range e.failed {
			if m.excused(key, mb, now) && (oldest == "" || failure.last.Before(e.failed[oldest].last)) {
				oldest = mb
			}
		}
		if oldest != "" {
			delete(e.failed, oldest)
		}
	}
	if len(e.failed) < maxSprayNamesPerIP {
		return true
	}
	if !m.excused(key, name, now) {
		e.untracked = sprayLatest(e.untracked, at)
		e.untrackedLogged.merge(logged, m.failureGapSeconds())
	}
	return false
}

// foldObservedExistence merges what separate failures say about one name
// over time. Unlike combineMailboxExistence, the fold for one request across
// a passdb chain, unknown here means no information (an IMAP failure carries
// none), so a missing answer outweighs it. One exists answer outweighs all.
func foldObservedExistence(a, b mailboxExistence) mailboxExistence {
	switch {
	case a == mailboxExists || b == mailboxExists:
		return mailboxExists
	case a == mailboxMissing || b == mailboxMissing:
		return mailboxMissing
	}
	return mailboxExistenceUnknown
}

func (e *sprayIP) pruneFailed(cutoff time.Time) {
	maps.DeleteFunc(e.failed, func(_ string, f sprayFailure) bool { return f.last.Before(cutoff) })
}

// forgetFailures drops e's failure evidence and the record of its verdicts.
func (e *sprayIP) forgetFailures() {
	e.failed = nil
	e.untracked, e.untrackedLogged = time.Time{}, failurePeriod{}
	e.verdictAt = time.Time{}
	e.observedAt, e.observedNames = time.Time{}, 0
}

// noteWeakAlert reports whether a compromise advisory for mailbox may fire, at
// most once per window, and records it. The record is capped like failed,
// oldest first, and grants no trust.
func (e *sprayIP) noteWeakAlert(mailbox string, now time.Time, window time.Duration) bool {
	at, ok := e.weakAlerted[mailbox]
	if ok && now.Sub(at) <= window {
		return false
	}
	if e.weakAlerted == nil {
		e.weakAlerted = make(map[string]time.Time)
	}
	if !ok && len(e.weakAlerted) >= maxSprayNamesPerIP {
		oldest := ""
		for mb, t := range e.weakAlerted {
			if oldest == "" || t.Before(e.weakAlerted[oldest]) {
				oldest = mb
			}
		}
		delete(e.weakAlerted, oldest)
	}
	e.weakAlerted[mailbox] = now
	return true
}

// noteObserved reports whether a spray advisory naming n
// untrusted mailboxes may fire, and records it: once per window, or sooner
// when n grows past what the last one listed.
func (e *sprayIP) noteObserved(n int, now time.Time, window time.Duration) bool {
	if !e.observedAt.IsZero() && now.Sub(e.observedAt) <= window && n <= e.observedNames {
		return false
	}
	e.observedAt, e.observedNames = now, n
	return true
}

// SMTP records one revocation for all spellings of a cPanel mailbox.
func (e *sprayIP) trustRevoked(mailbox string, now time.Time, window time.Duration) bool {
	if len(e.revoked) == 0 {
		return false
	}
	if at, ok := e.revoked[mailbox]; ok && now.Sub(at) <= window {
		return true
	}
	at, ok := e.revoked[crackMailbox(mailbox)]
	return ok && now.Sub(at) <= window
}

// noteRevoked remembers a crack on mailbox at "at" for the window. Losing a
// cracked mailbox at the name cap must not turn its next login into clean
// evidence. Crack overflow stays separate from failed-login overflow so
// an operator release can clear failures without restoring cracked trust.
func (e *sprayIP) noteRevoked(mailbox string, at time.Time, window time.Duration) {
	maps.DeleteFunc(e.revoked, func(_ string, t time.Time) bool { return at.Sub(t) > window })
	if _, ok := e.revoked[mailbox]; ok || len(e.revoked) < maxSprayNamesPerIP {
		if e.revoked == nil {
			e.revoked = make(map[string]time.Time)
		}
		e.revoked[mailbox] = at
		return
	}
	if at.After(e.revokedOverflow) {
		e.revokedOverflow = at
	}
}

// setSource records ip's verdict cadence. At the cap the record that lapses
// first goes; losing a live one only lets an address already reported draw
// another verdict.
func (e *sprayIP) setSource(ip string, src spraySource) {
	if _, ok := e.sources[ip]; !ok && len(e.sources) >= maxSprayNamesPerIP {
		first := ""
		for a, s := range e.sources {
			if first == "" || s.lapse().Before(e.sources[first].lapse()) {
				first = a
			}
		}
		delete(e.sources, first)
	}
	if e.sources == nil {
		e.sources = make(map[string]spraySource)
	}
	e.sources[ip] = src
}

func (e *sprayIP) hasUntracked(now time.Time, window time.Duration) bool {
	return (!e.untracked.IsZero() && now.Sub(e.untracked) <= window) ||
		(!e.revokedOverflow.IsZero() && now.Sub(e.revokedOverflow) <= window)
}

// staleFailures reports whether name failed at least twice in the window,
// the first time at least sprayStaleSpread ago: a saved password gone
// stale, not a typo (4d).
func (e *sprayIP) staleFailures(name string, now time.Time, window time.Duration) bool {
	f, ok := e.failed[name]
	return ok && now.Sub(f.last) <= window && f.count >= 2 && now.Sub(f.first) >= sprayStaleSpread
}

// recordTrust records a clean login and reports whether a live trust record
// already existed. A record idle for a whole window starts over.
func (m *mailSpray) recordTrust(k sprayTrustKey, now time.Time) bool {
	t, ok := m.trust[k]
	live := ok && now.Sub(t.last) <= m.cfg.Window
	if !live {
		t = sprayTrust{first: now, last: now}
	} else {
		t.refresh(now)
	}
	if ok {
		m.trust[k] = t
		m.markTrust(k.ip)
	} else {
		m.addTrust(k, t)
	}
	m.evictTrust(k)
	return live
}

// addTrust stores a new record. It makes room in its IP's and its mailbox's
// share first, so one owned mailbox cannot fill the pool from fresh IPs.
func (m *mailSpray) addTrust(k sprayTrustKey, t sprayTrust) {
	if mbs := m.trustByIP[k.ip]; len(mbs) >= maxSprayTrustPerIP {
		m.dropTrust(m.oldestTrust(mbs, func(mb string) sprayTrustKey { return sprayTrustKey{k.ip, mb} }))
	}
	if ips := m.trustByMailbox[k.mailbox]; len(ips) >= maxSprayTrustIPsPerMailbox {
		m.dropTrust(m.oldestTrust(ips, func(ip string) sprayTrustKey { return sprayTrustKey{ip, k.mailbox} }))
	}
	setAdd(m.trustByIP, k.ip, k.mailbox)
	setAdd(m.trustByMailbox, k.mailbox, k.ip)
	setAdd(m.trustByKey, sprayEvidenceKey(k.ip), k.ip)
	m.trust[k] = t
	m.markTrust(k.ip)
}

func (m *mailSpray) dropTrust(k sprayTrustKey) {
	_, ok := m.trust[k]
	delete(m.trust, k)
	setDel(m.trustByIP, k.ip, k.mailbox)
	setDel(m.trustByMailbox, k.mailbox, k.ip)
	if ok && len(m.trustByIP[k.ip]) == 0 {
		setDel(m.trustByKey, sprayEvidenceKey(k.ip), k.ip)
	}
	if ok {
		m.markTrust(k.ip)
	}
}

// oldestTrust returns the record with the oldest last success among set.
func (m *mailSpray) oldestTrust(set map[string]struct{}, key func(string) sprayTrustKey) sprayTrustKey {
	var oldest sprayTrustKey
	found := false
	for s := range set {
		k := key(s)
		if !found || m.trust[k].last.Before(m.trust[oldest].last) {
			oldest, found = k, true
		}
	}
	return oldest
}

// noteBlock records that ip is blocked for spraying until end. One evidence
// key holds at most maxSprayNamesPerIP markers, so one IPv6 host cycling
// its /64 cannot evict other networks' markers: past that its
// soonest-ending marker goes, and a marker ending before all of them is not
// kept. The pool holds at most maxSprayMarkers, soonest-ending out first.
// Losing a marker only costs the re-block shortcut.
func (m *mailSpray) noteBlock(ip string, end time.Time) {
	key := sprayEvidenceKey(ip)
	if _, ok := m.blocks[ip]; !ok && len(m.blocksByKey[key]) >= maxSprayNamesPerIP {
		first := ""
		for a := range m.blocksByKey[key] {
			if first == "" || m.blocks[a].Before(m.blocks[first]) {
				first = a
			}
		}
		if end.Before(m.blocks[first]) {
			return
		}
		m.dropBlock(first)
	}
	m.blocks[ip] = end
	setAdd(m.blocksByKey, key, ip)
	m.markBlock(ip)
	sprayEvict(m.blocks, maxSprayMarkers, ip, new(int),
		func(time.Time) int { return 0 },
		func(end time.Time) time.Time { return end },
		m.dropBlock)
}

func (m *mailSpray) dropBlock(ip string) {
	delete(m.blocks, ip)
	setDel(m.blocksByKey, sprayEvidenceKey(ip), ip)
	m.markBlock(ip)
}

func setAdd(idx map[string]map[string]struct{}, k, v string) {
	if idx[k] == nil {
		idx[k] = make(map[string]struct{})
	}
	idx[k][v] = struct{}{}
}

func setDel(idx map[string]map[string]struct{}, k, v string) {
	delete(idx[k], v)
	if len(idx[k]) == 0 {
		delete(idx, k)
	}
}

// agedTrust is trust that is still live and older than TrustAge (4b).
func (m *mailSpray) agedTrust(ip, mailbox string, now time.Time) bool {
	t, ok := m.trust[sprayTrustKey{ip, mailbox}]
	return ok && now.Sub(t.last) <= m.cfg.Window && now.Sub(t.first) >= m.cfg.TrustAge
}

// excused reports whether an address of evidence key holds aged trust on
// mailbox. Trust is earned per address, but an IPv6 /64 is one network's
// evidence, so trust any of its addresses earned excuses failures on that
// mailbox for all of them. An IPv4 key holds only its own address.
func (m *mailSpray) excused(key, mailbox string, now time.Time) bool {
	a, b := m.trustByKey[key], m.trustByMailbox[mailbox]
	if len(a) > len(b) {
		a, b = b, a
	}
	for ip := range a {
		if _, ok := b[ip]; ok && m.agedTrust(ip, mailbox, now) {
			return true
		}
	}
	return false
}

func (m *mailSpray) firstUntrustedFailure(key string, now time.Time) time.Time {
	var first time.Time
	if e := m.ips[key]; e != nil {
		for name, f := range e.failed {
			if now.Sub(f.last) <= m.cfg.Window && !m.excused(key, name, now) && (first.IsZero() || f.first.Before(first)) {
				first = f.first
			}
		}
	}
	return first
}

// keyTrustCount counts, up to limit, the mailboxes other than except that
// addresses of evidence key hold aged trust on from before its active
// untrusted failures. The scan is bounded by the trust pool and stops at limit.
func (m *mailSpray) keyTrustCount(key, except string, limit int, now time.Time) int {
	first := m.firstUntrustedFailure(key, now)
	seen := make(map[string]struct{}, limit)
	for ip := range m.trustByKey[key] {
		for mb := range m.trustByIP[ip] {
			if mb == except || !m.agedTrust(ip, mb, now) {
				continue
			}
			if !first.IsZero() && !m.trust[sprayTrustKey{ip, mb}].first.Before(first) {
				continue
			}
			seen[mb] = struct{}{}
			if len(seen) >= limit {
				return len(seen)
			}
		}
	}
	return len(seen)
}

// untrusted returns the key's failed names in the window that no address of
// the key holds aged trust on, sorted.
func (m *mailSpray) untrusted(e *sprayIP, key string, now time.Time) []string {
	var out []string
	for name, f := range e.failed {
		if now.Sub(f.last) <= m.cfg.Window && !m.excused(key, name, now) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// verdict builds ip's verdict. An enforce mode block with a length leaves
// a marker for ip until the block ends.
func (m *mailSpray) verdict(e *sprayIP, ip string, v sprayVerdict, customer bool, now time.Time) *sprayVerdict {
	// Use the same standing decision for the rule and its block length.
	if v.Block && m.cfg.Mode == sprayEnforce && !customer {
		v.BlockTTL = m.cfg.BlockTTL
		if v.BlockTTL > 0 {
			m.noteBlock(ip, now.Add(v.BlockTTL))
		}
	}
	if len(v.Targets) > maxMailTargetsListed {
		v.Extra = len(v.Targets) - maxMailTargetsListed
		v.Targets = v.Targets[:maxMailTargetsListed:maxMailTargetsListed]
	}
	e.verdictAt = now
	return &v
}

// corroborate notes that ip's network tried the missing name and returns how
// many networks tried it within the window.
func (m *mailSpray) corroborate(name, ip string, now time.Time) int {
	key := sprayNetworkKey(ip)
	n := m.names[name]
	if key == "" {
		return m.networkCount(n, now)
	}
	if n == nil {
		n = &sprayName{networks: make(map[string]time.Time)}
		m.names[name] = n
	}
	n.note(key, now)
	m.markName(name)
	m.evictNames(name, now)
	return m.networkCount(n, now)
}

// note records that network key tried the name at "at", dropping the oldest
// network at the cap.
func (n *sprayName) note(key string, at time.Time) {
	if _, ok := n.networks[key]; !ok && len(n.networks) >= maxSprayNetworksPerName {
		oldest := ""
		for k, ts := range n.networks {
			if oldest == "" || ts.Before(n.networks[oldest]) {
				oldest = k
			}
		}
		delete(n.networks, oldest)
	}
	n.networks[key] = at
	if at.After(n.last) {
		n.last = at
	}
}

func (m *mailSpray) networkCount(n *sprayName, now time.Time) int {
	if n == nil {
		return 0
	}
	c := 0
	for _, ts := range n.networks {
		if now.Sub(ts) <= m.cfg.Window {
			c++
		}
	}
	return c
}

// corroboratedMissing reports whether name is missing for this IP and tried
// from enough networks for rule 2.
func (m *mailSpray) corroboratedMissing(e *sprayIP, name string, now time.Time) bool {
	return m.cfg.MissingNetworks > 0 && e.failed[name].exist == mailboxMissing &&
		m.networkCount(m.names[name], now) >= m.cfg.MissingNetworks
}

// Evidence eviction ranks, lowest dropped first. Attacker-chosen IPs and
// names come cheap, so one-shot entries go before multi-failure evidence and
// IPs that drew a verdict.
const (
	sprayRankOneShot = iota
	sprayRankRepeat
	sprayRankVerdict
)

func (m *mailSpray) ipRank(e *sprayIP, now time.Time) int {
	if !e.verdictAt.IsZero() && now.Sub(e.verdictAt) <= m.cfg.Window {
		return sprayRankVerdict
	}
	for _, at := range e.revoked {
		if now.Sub(at) <= m.cfg.Window {
			return sprayRankVerdict
		}
	}
	if e.hasUntracked(now, m.cfg.Window) {
		return sprayRankRepeat
	}
	n := 0
	for _, f := range e.failed {
		if now.Sub(f.last) <= m.cfg.Window {
			if f.count >= 2-n {
				return sprayRankRepeat
			}
			n += f.count
		}
	}
	return sprayRankOneShot
}

func (m *mailSpray) evictIPs(keep string, now time.Time) {
	sprayEvict(m.ips, m.cfg.MaxIPs, keep, &m.ipFloor,
		func(e *sprayIP) int { return m.ipRank(e, now) },
		func(e *sprayIP) time.Time { return e.lastSeen },
		func(ip string) {
			delete(m.ips, ip)
			m.markIP(ip)
		})
}

// evictTrust drops the oldest last success first: trust is earned with a real
// password, so recency is all that tells records apart.
func (m *mailSpray) evictTrust(keep sprayTrustKey) {
	sprayEvict(m.trust, m.cfg.MaxIPs, keep, new(int),
		func(sprayTrust) int { return 0 },
		func(t sprayTrust) time.Time { return t.last },
		m.dropTrust)
}

// evictNames keeps names already over the rule 2 bar ahead of a flood of
// invented ones. Such a name ranks with verdict evidence.
func (m *mailSpray) evictNames(keep string, now time.Time) {
	sprayEvict(m.names, maxSprayCorroborationNames, keep, &m.nameFloor,
		func(n *sprayName) int {
			if m.cfg.MissingNetworks > 0 && m.networkCount(n, now) >= m.cfg.MissingNetworks {
				return sprayRankVerdict
			}
			return sprayRankOneShot
		},
		func(n *sprayName) time.Time { return n.last },
		func(name string) {
			delete(m.names, name)
			m.markName(name)
		})
}

type sprayVictim[K comparable] struct {
	key  K
	rank int
	seen time.Time
}

// sprayEvict drops the lowest rank first, then the least recently seen.
// keep wins ties within its rank, but cannot displace a higher rank. Once
// within limit, batch removal goes on to 95% of it, through one-shot and
// multi-failure entries alike, but stops before entries over a bar
// (sprayRankVerdict): spare capacity must not cost them. It then records
// their rank in *floor, as every entry left ranks at least that high.
// While that holds, a newcomer ranked below the floor is the one entry a
// sort would drop, so it is dropped without sorting the pool. One admitted
// into spare room instead ends the promise. drop also updates indexes.
func sprayEvict[K comparable, V any](m map[K]V, limit int, keep K, floor *int, rank func(V) int, seen func(V) time.Time, drop func(K)) {
	if v, ok := m[keep]; ok && *floor > 0 && rank(v) < *floor {
		if len(m) <= limit {
			*floor = 0
			return
		}
		drop(keep)
	}
	if len(m) <= limit {
		return
	}
	victims := make([]sprayVictim[K], 0, len(m))
	for k, v := range m {
		victims = append(victims, sprayVictim[K]{k, rank(v), seen(v)})
	}
	slices.SortFunc(victims, func(a, b sprayVictim[K]) int {
		if c := cmp.Compare(a.rank, b.rank); c != 0 {
			return c
		}
		if c := a.seen.Compare(b.seen); c != 0 {
			return c
		}
		if a.key == keep && b.key != keep {
			return 1
		}
		if b.key == keep && a.key != keep {
			return -1
		}
		return 0
	})
	target := limit * 95 / 100
	if limit > 0 {
		target = max(1, target)
	}
	lastRank := victims[0].rank
	for _, v := range victims {
		if len(m) <= target {
			break
		}
		if len(m) <= limit && v.rank > lastRank && v.rank >= sprayRankVerdict {
			*floor = v.rank
			break
		}
		drop(v.key)
		lastRank = v.rank
	}
}

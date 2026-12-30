package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/mailstats"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
)

const (
	reputationCacheFile      = "reputation_cache.json"
	reputationEximMainlog    = platform.EximMainLog
	reputationWHMAccessLog   = "/usr/local/cpanel/logs/access_log"
	cacheExpiry              = 6 * time.Hour
	errorCacheExpiry         = 1 * time.Hour // cache transient API errors to avoid retrying same IP
	abuseConfidenceThreshold = 50
	maxQueriesPerCycle       = 5    // max AbuseIPDB API calls per 10-min cycle (~720/day, fits free tier)
	maxCacheEntries          = 5000 // cap cache size
	reputationHealthReminder = 24 * time.Hour
	reputationQuotaStateKey  = "_reputation_health:quota"
	reputationFeedStateKey   = "_reputation_health:feed_stale"
	sharedSendersStateKey    = "_reputation_health:shared_senders"
)

var reputationHealthStateKeys = map[string]string{
	logicalOwnerReputationQuota:     reputationQuotaStateKey,
	logicalOwnerReputationFeedStale: reputationFeedStateKey,
	logicalOwnerSharedSendersStale:  sharedSendersStateKey,
}

// SharedSendersHealth is the spam source detector's answer about its list of
// shared mail services, which spam source reports wait for.
type SharedSendersHealth int

const (
	// SharedSendersUnknown means no answer yet: the detector is starting and
	// has not finished a refresh. A warning already shown stays as it is.
	SharedSendersUnknown SharedSendersHealth = iota
	// SharedSendersOK means the list is current or the detector is off.
	SharedSendersOK
	// SharedSendersStale means the list is not current after a refresh.
	SharedSendersStale
)

var sharedSendersHealth atomic.Pointer[func(time.Time) SharedSendersHealth]

// SetSharedSendersHealth wires the spam source detector's answer. Passing nil
// clears it, which reads as SharedSendersUnknown.
func SetSharedSendersHealth(fn func(time.Time) SharedSendersHealth) {
	if fn == nil {
		sharedSendersHealth.Store(nil)
		return
	}
	sharedSendersHealth.Store(&fn)
}

// SharedSendersHealthAt asks the wired detector, if any.
func SharedSendersHealthAt(now time.Time) SharedSendersHealth {
	if fn := sharedSendersHealth.Load(); fn != nil {
		health := (*fn)(now)
		// Shutdown can retire this callback and remove its detector while
		// it runs. That late answer cannot establish recovery or staleness.
		if sharedSendersHealth.Load() == fn {
			return health
		}
	}
	return SharedSendersUnknown
}

// maxDailyAbuseQueries is the store-backed daily circuit-breaker below
// the 1000/day free-tier ceiling. The 100-slot cushion below 1000 leaves
// room for API-side accounting differences and fallback paths that cannot
// share the store counter. Declared as a var (not const) so tests can lower it
// without burning seconds on 900 bbolt transactions. Production callers
// must not modify this.
var maxDailyAbuseQueries = 900

// abuseIPDBEndpoint is the URL queried for IP reputation. Declared as a
// var (not const) so tests can point it at an httptest server. Production
// callers must not modify this.
var abuseIPDBEndpoint = "https://api.abuseipdb.com/api/v2/check"

// abuseIPDBClient is the HTTP client used for AbuseIPDB queries. Declared
// at package scope so tests can swap in a mock client (e.g., one whose
// transport routes all traffic to an httptest server).
var abuseIPDBClient = &http.Client{Timeout: 10 * time.Second}

type reputationCache struct {
	Entries map[string]*reputationEntry `json:"entries"`

	// dirty tracks entries touched since load. nil means the cache was
	// assembled directly rather than hydrated by loadReputationCache, in
	// which case a save persists every entry.
	dirty map[string]bool

	// removed tracks evictions since load so bbolt saves can delete entries
	// pruned from the in-memory view.
	removed map[string]bool
}

// Keep the normal error score and backoff. Scans during backoff still
// need to distinguish a limited reply from a complete lookup.
const limitedReplyCategory = "error: oversized reputation reply"

type reputationEntry struct {
	Score     int       `json:"score"`
	Category  string    `json:"category"`
	CheckedAt time.Time `json:"checked_at"`
}

// set records an entry and marks it changed so a bbolt-backed save can
// persist just this cycle's writes instead of the whole map.
func (c *reputationCache) set(ip string, e *reputationEntry) {
	c.Entries[ip] = e
	if c.dirty != nil {
		c.dirty[ip] = true
		delete(c.removed, ip)
	}
}

// remove evicts an entry. Deleting any pending dirty mark keeps a later
// save from writing what eviction just removed; recording the removal lets
// bbolt delete a prior stored value for the same IP.
func (c *reputationCache) remove(ip string) {
	delete(c.Entries, ip)
	if c.dirty != nil {
		delete(c.dirty, ip)
		if c.removed != nil {
			c.removed[ip] = true
		}
	}
}

// changedEntries returns what a bbolt-backed save must persist. Without
// change tracking every entry counts as changed. With tracking, only
// entries touched since load and still present are returned: re-putting
// the full map here used to resurrect every entry the TTL/cap prune had
// just deleted, so the bucket grew without bound.
func (c *reputationCache) changedEntries() map[string]store.ReputationEntry {
	out := make(map[string]store.ReputationEntry)
	if c.dirty == nil {
		for ip, e := range c.Entries {
			out[ip] = store.ReputationEntry{Score: e.Score, Category: e.Category, CheckedAt: e.CheckedAt}
		}
		return out
	}
	for ip := range c.dirty {
		e, ok := c.Entries[ip]
		if !ok {
			continue
		}
		out[ip] = store.ReputationEntry{Score: e.Score, Category: e.Category, CheckedAt: e.CheckedAt}
	}
	return out
}

// CheckIPReputation looks up non-infra IPs against threat intelligence.
// Four-tier approach:
//  1. Skip if already blocked
//  2. Check local threat DB (permanent blocklist + free feeds)
//  3. Check AbuseIPDB cache
//  4. Query AbuseIPDB for truly unknown IPs (max 5/cycle, ~720/day)
func CheckIPReputation(ctx context.Context, cfg *config.Config, scanState *state.Store) []alert.Finding {
	sdb := store.Global()
	now := time.Now()
	quotaExhausted := !abuseQuotaReady(sdb, now)
	var findings []alert.Finding

	supplementalAgg := newSupplementalThreatAggregator(cfg)
	ips, sightings, rewritten := collectRecentSightings(ctx, cfg, now)
	if len(ips) == 0 {
		return reputationHealthFindings(ctx, cfg, sdb, scanState, now, quotaExhausted)
	}

	alreadyBlocked := loadAllBlockedIPs(cfg.StatePath)
	threatDB := GetThreatDB()
	cache := loadReputationCache(cfg.StatePath)
	client := abuseIPDBClient
	utcDay := now.UTC().Format("2006-01-02")

	// Two-pass design so the slow AbuseIPDB HTTP queries can run in
	// parallel:
	//
	//   Pass 1 (serial): walk every IP and resolve via tier 1/2/3 plus
	//   the supplemental aggregator. Collect the IPs that genuinely
	//   need a tier-4 HTTP lookup into pendingQueries.
	//
	//   Pass 2 (parallel, up to maxQueriesPerCycle workers): fan out
	//   queryAbuseIPDB and collect results.
	//
	//   Pass 3 (serial): apply results back into the cache and emit
	//   findings.
	//
	// Pre-cache, all five HTTP queries ran in a serial loop, so a
	// cycle paid ~5x worst-case AbuseIPDB latency. A busy production
	// host saw ip_reputation averaging ~3.6 s per run because of
	// this; the fan-out brings that down to ~max(single-call latency).
	type pendingQuery struct {
		ip     string
		source string
	}
	var pendingQueries []pendingQuery

	for ip, source := range ips {
		// A source that authenticated successfully holds valid credentials and is
		// a real customer on a recycled dynamic/CGNAT address, not a drive-by
		// scanner. Reputation auto-block keys on mere passive access, so without
		// this skip a legitimate customer whose ISP-recycled IP appears in a
		// public feed gets a block the instant they open webmail or cPanel. Genuine
		// attacks from the same IP are still caught by the brute-force,
		// compromise, and takeover detectors, which do not honour this exemption.
		// A login sshd recorded is independent evidence from that address.
		if source != reputationViaSSHJournal && recentlyAuthenticated(ip, now) {
			continue
		}

		// Tier 1: Skip if already blocked
		if alreadyBlocked[ip] {
			continue
		}

		// Tier 2: Check local threat DB
		if threatDB != nil {
			if match, found := threatDB.LookupMatch(ip); found {
				seen := time.Now()
				expires := seen.Add(cacheExpiry)
				if !match.ExpiresAt.IsZero() && match.ExpiresAt.Before(expires) {
					expires = match.ExpiresAt
				}
				findings = append(findings, alert.Finding{
					Severity:         reputationSightingSeverity(source),
					Check:            "ip_reputation",
					Message:          fmt.Sprintf(reputationMessagePrefix+"%s (source: %s)", ip, match.Source),
					Details:          fmt.Sprintf("Detected via: %s\nMatched in local threat intelligence database", source),
					Timestamp:        seen,
					SourceIP:         ip,
					Intel:            &admission.IntelRef{Source: intelSource("threatdb:", match.Source), Expires: expires},
					MailLoginFailure: source == reputationViaMailLogin,
				})
				continue
			}
		}

		// Tier 3: Check AbuseIPDB cache. Treat entries with CheckedAt in
		// the future (legacy data written by a prior buggy error-caching
		// formula) as expired so they get re-queried or aged out.
		if entry, ok := cache.Entries[ip]; ok {
			age := time.Since(entry.CheckedAt)
			if age >= 0 && age < cacheExpiry {
				if entry.Score == -1 && entry.Category == limitedReplyCategory {
					markCheckIncomplete(ctx, "ip_reputation")
				}
				if entry.Score >= abuseConfidenceThreshold {
					appendReputationFinding(&findings, ip, source, "AbuseIPDB", entry.Score, entry.Category, entry.CheckedAt.Add(cacheExpiry))
				} else {
					supplementalThreatScore(ctx, supplementalAgg, ip).appendIfListed(&findings, ip, source)
				}
				continue
			}
		}

		// Tier 4 candidate; defer the HTTP call to pass 2 unless the
		// quota / config gates already preclude querying. An address only
		// a writable log names gets no lookup: forged nominations would
		// spend the lookups trusted sightings need.
		if cfg.Reputation.AbuseIPDBKey == "" || quotaExhausted || len(pendingQueries) >= maxQueriesPerCycle || writableSighting(source) {
			supplementalThreatScore(ctx, supplementalAgg, ip).appendIfListed(&findings, ip, source)
			continue
		}

		pendingQueries = append(pendingQueries, pendingQuery{ip: ip, source: source})
	}

	// Pass 2: reserve daily quota slots up front and fan out the HTTP
	// calls. The pre-reservation matches the prior "count the attempt
	// before the call so a crash or network hang still consumes a slot"
	// guarantee, while keeping near-cap cycles from spending more slots
	// than the store can reserve.
	type queryResult struct {
		score    int
		category string
		err      error
	}
	var refusedQueries []pendingQuery
	if len(pendingQueries) > 0 && sdb != nil {
		reserved := sdb.ReserveAbuseQuerySlots(utcDay, len(pendingQueries), maxDailyAbuseQueries)
		refusedQueries = pendingQueries[reserved:]
		pendingQueries = pendingQueries[:reserved]
	}

	batch := &reputationQueryBatch{}
	queryWork := make([]*reputationQueryWork, len(pendingQueries))
	for i := range queryWork {
		queryWork[i] = reputationQueries.begin(batch)
	}
	defer func() {
		for _, work := range queryWork {
			work.finish(false)
		}
	}()

	// Reserved work already exists while the refused tail is scored. Publish
	// it first so a stalled or abandoned fallback cannot hide those queries.
	for _, q := range refusedQueries {
		supplementalThreatScore(ctx, supplementalAgg, q.ip).appendIfListed(&findings, q.ip, q.source)
	}

	results := make(map[string]queryResult, len(pendingQueries))
	quotaErrorObserved := false
	if len(pendingQueries) > 0 {
		var mu sync.Mutex
		var wg sync.WaitGroup
		workers := len(pendingQueries)
		if workers > maxQueriesPerCycle {
			workers = maxQueriesPerCycle
		}
		jobs := make(chan int, len(pendingQueries))
		for i := range pendingQueries {
			jobs <- i
		}
		close(jobs)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for index := range jobs {
					q, work := pendingQueries[index], queryWork[index]
					work.start(client.Timeout)
					func() {
						completed := false
						defer func() { work.returned(completed) }()
						score, category, err := queryAbuseIPDB(client, q.ip, cfg.Reputation.AbuseIPDBKey, work)
						if err != nil && !abuseQuotaError(err) {
							work.fail()
						}
						mu.Lock()
						results[q.ip] = queryResult{score: score, category: category, err: err}
						mu.Unlock()
						completed = true
					}()
				}
			}()
		}
		wg.Wait()
	}

	// Pass 3: apply each tier-4 result back into cache + findings.
	// Serial so cache writes and quota-exhaustion handling stay
	// consistent regardless of which worker observed which HTTP error.
	var cacheWork []*reputationQueryWork
	for index, q := range pendingQueries {
		work := queryWork[index]
		work.phase(true)
		res, ok := results[q.ip]
		if !ok {
			work.finish(false)
			continue
		}
		if res.err != nil {
			if abuseQuotaError(res.err) {
				quotaErrorObserved = true
				resetAt := nextUTCMidnight(time.Now())
				fmt.Fprintf(os.Stderr, "abuseipdb: quota exhausted (%v), pausing lookups until %s\n",
					res.err, resetAt.Format(time.RFC3339))
				// Persisted backoff is the load-bearing signal for the
				// next cycle's classifier; the cycle-local quotaExhausted
				// flag has no further reader past this loop.
				if sdb != nil {
					if err := sdb.SetAbuseQuotaExhaustedUntil(resetAt); err != nil {
						work.fail()
						fmt.Fprintf(os.Stderr, "abuseipdb: persisting quota backoff: %v\n", err)
					}
				}
				supplementalResultThreatScore(ctx, cfg, supplementalAgg, q.ip, work).appendIfListed(&findings, q.ip, q.source)
				work.finish(true)
				continue
			}
			if errors.Is(res.err, remotedata.ErrNoReader) {
				markCheckIncomplete(ctx, "ip_reputation")
				work.finish(false)
				continue
			}
			category := fmt.Sprintf("error: %v", res.err)
			if errors.Is(res.err, errServiceReplyTooLarge) {
				category = limitedReplyCategory
				markCheckIncomplete(ctx, "ip_reputation")
			}
			cache.set(q.ip, &reputationEntry{
				Score:    -1,
				Category: category,
				// CheckedAt is shifted into the past so time.Since returns
				// ~(cacheExpiry-errorCacheExpiry) immediately; the Tier-3
				// freshness check then flips false after a further
				// errorCacheExpiry, giving a real ~1h TTL on error entries.
				CheckedAt: time.Now().Add(-(cacheExpiry - errorCacheExpiry)),
			})
			supplementalResultThreatScore(ctx, cfg, supplementalAgg, q.ip, work).appendIfListed(&findings, q.ip, q.source)
			work.phase(false)
			cacheWork = append(cacheWork, work)
			continue
		}

		cache.set(q.ip, &reputationEntry{
			Score:     res.score,
			Category:  res.category,
			CheckedAt: time.Now(),
		})

		verdict := reputationScore{score: res.score, category: res.category, provider: "AbuseIPDB", expires: cache.Entries[q.ip].CheckedAt.Add(cacheExpiry)}
		if supplemental := supplementalResultThreatScore(ctx, cfg, supplementalAgg, q.ip, work); supplemental.score > verdict.score {
			verdict = supplemental
		}
		verdict.appendIfListed(&findings, q.ip, q.source)
		work.phase(false)
		cacheWork = append(cacheWork, work)
	}

	// All results awaiting the shared cache commit retain their own owner.
	for _, work := range cacheWork {
		work.phase(true)
	}
	cleanCache(cache)
	saved := saveReputationCache(cfg.StatePath, cache)
	for _, work := range cacheWork {
		work.finish(saved)
	}
	stampReputationSightings(findings, sightings, rewritten, ips)
	pinReputationIntel(findings, sdb, cfg.StatePath, now)
	healthNow := time.Now()
	quotaExhausted = quotaErrorObserved || !abuseQuotaReady(sdb, healthNow)
	findings = append(findings, reputationHealthFindings(ctx, cfg, sdb, scanState, healthNow, quotaExhausted)...)

	return findings
}

// reputationUpstream outlives the cycle: its cache and breaker only work
// across cycles.
var reputationUpstream struct {
	sync.Mutex
	cfg    threatintel.UpstreamConfig
	source *threatintel.UpstreamSource
}

func reputationUpstreamSource(cfg threatintel.UpstreamConfig) *threatintel.UpstreamSource {
	reputationUpstream.Lock()
	defer reputationUpstream.Unlock()
	if reputationUpstream.source == nil || reputationUpstream.cfg != cfg {
		reputationUpstream.cfg = cfg
		reputationUpstream.source = threatintel.NewUpstreamSource(cfg)
	}
	return reputationUpstream.source
}

func resetReputationUpstream() {
	reputationUpstream.Lock()
	defer reputationUpstream.Unlock()
	reputationUpstream.source = nil
}

func newSupplementalThreatAggregator(cfg *config.Config) *threatintel.Aggregator {
	if !cfg.Reputation.Upstream.Enabled {
		threatintel.ClearUpstreamMetricsSource()
		resetReputationUpstream()
	}
	if !cfg.Reputation.Rspamd.Enabled && !cfg.Reputation.Upstream.Enabled {
		return nil
	}
	agg := threatintel.NewAggregator()
	if cfg.Reputation.Rspamd.Enabled {
		agg.Register(threatintel.NewRspamdSource(
			cfg.Reputation.Rspamd.URL,
			cfg.Reputation.Rspamd.Token,
			cfg.Reputation.Rspamd.TokenEnv,
		))
	}
	if cfg.Reputation.Upstream.Enabled {
		upstream := reputationUpstreamSource(threatintel.UpstreamConfig{
			URL:      cfg.Reputation.Upstream.URL,
			Token:    cfg.Reputation.Upstream.Token,
			TokenEnv: cfg.Reputation.Upstream.TokenEnv,
			CacheTTL: time.Duration(cfg.Reputation.Upstream.CacheTTLMin) * time.Minute,
			Timeout:  time.Duration(cfg.Reputation.Upstream.TimeoutSec) * time.Second,
		})
		threatintel.RegisterUpstreamMetrics(metrics.Default(), upstream)
		agg.Register(upstream)
	}
	return agg
}

type reputationScore struct {
	score              int
	provider, category string
	expires            time.Time
}

func (v reputationScore) appendIfListed(findings *[]alert.Finding, ip, source string) {
	if v.score >= abuseConfidenceThreshold {
		appendReputationFinding(findings, ip, source, v.provider, v.score, v.category, v.expires)
	}
}

func supplementalResultThreatScore(ctx context.Context, cfg *config.Config, agg *threatintel.Aggregator, ip string, work *reputationQueryWork) reputationScore {
	if agg == nil {
		return reputationScore{}
	}
	// The aggregator runs its sources serially. Keep their configured HTTP
	// budget, and a minute for the worker that reads each reply, separate from
	// cache writes and other local result handling.
	var budget time.Duration
	if cfg.Reputation.Rspamd.Enabled {
		budget += 5*time.Second + remotedata.ParseBudget
	}
	if cfg.Reputation.Upstream.Enabled {
		timeout := cfg.Reputation.Upstream.TimeoutSec
		if timeout == 0 {
			timeout = 5
		}
		budget += time.Duration(timeout)*time.Second + remotedata.ParseBudget
	}
	work.consuming(ctx, budget)
	defer work.phase(true)
	return supplementalThreatScore(ctx, agg, ip)
}

// A tie names the same provider regardless of map iteration order.
func supplementalThreatScore(ctx context.Context, agg *threatintel.Aggregator, ip string) reputationScore {
	if agg == nil {
		return reputationScore{}
	}
	res, err := agg.Score(ctx, ip)
	if err != nil || res.AggregatedScore == 0 {
		return reputationScore{}
	}
	// Identify the source with the highest individual score so callers can
	// label findings accurately (e.g. "Rspamd" vs "Upstream").
	dominant := "supplemental"
	max := 0
	for name, s := range res.Sources {
		if s > max || (s == max && name < dominant) {
			max = s
			dominant = name
		}
	}
	expires := time.Now().Add(cacheExpiry)
	if !res.Expires.IsZero() && res.Expires.Before(expires) {
		expires = res.Expires
	}
	return reputationScore{score: res.AggregatedScore, provider: capitalizeProvider(dominant), category: dominant + " history", expires: expires}
}

// capitalizeProvider title-cases known source names for operator-facing
// messages ("rspamd" -> "Rspamd", "upstream" -> "Upstream").
func capitalizeProvider(name string) string {
	if len(name) == 0 {
		return name
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

// reputationSightingSeverity grades a threat-intel sighting by what the IP
// was doing. Auth-surface contact (SSH, mail credential attacks) is an
// active threat and stays Critical; a passive web sighting of a listed IP
// is ambient scanner noise, downgraded to High so thousands of drive-by
// scanners do not drown compromise-class Criticals. Auto-block eligibility
// is keyed on the check name and is not affected by this severity. Unknown
// future surfaces fail closed to Critical.
func reputationSightingSeverity(detectedVia string) alert.Severity {
	switch detectedVia {
	case "HTTP request", "cPanel/WHM access":
		return alert.High
	default:
		return alert.Critical
	}
}

// reputationViaMailLogin names the sighting of an address in failed IMAP or
// POP3 logins. Its findings are mail attacks, not web attacks.
const reputationViaMailLogin = "Dovecot IMAP/POP3 auth failure"

// reputationMessagePrefix opens every ip_reputation message; the address
// follows it up to " (". ReputationMessageSourceIP depends on that form.
const reputationMessagePrefix = "Known malicious IP accessing server: "

// appendReputationFinding reports a listed address. expires is when the
// provider's claim lapses: the cache entry's end for a cached score, one
// cache period for a fresh one.
func appendReputationFinding(findings *[]alert.Finding, ip, detectedVia, provider string, score int, category string, expires time.Time) {
	*findings = append(*findings, alert.Finding{
		Severity:         reputationSightingSeverity(detectedVia),
		Check:            "ip_reputation",
		Message:          fmt.Sprintf(reputationMessagePrefix+"%s (%s score: %d/100)", ip, provider, score),
		Details:          fmt.Sprintf("Detected via: %s\nCategory: %s\nThis IP is reported in threat intelligence databases", detectedVia, category),
		Timestamp:        time.Now(),
		SourceIP:         ip,
		Intel:            &admission.IntelRef{Source: intelSource("", strings.ToLower(provider)), Expires: expires},
		MailLoginFailure: detectedVia == reputationViaMailLogin,
	})
}

// intelSource names an intel provider as a bounded token: printable bytes
// only, at most 64 of them.
func intelSource(prefix, name string) string {
	b := []byte(prefix + name)
	for i, c := range b {
		if c < 0x21 || c > 0x7e {
			b[i] = '_'
		}
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return string(b)
}

// reputationHealthFindings surfaces degraded reputation coverage: an
// exhausted AbuseIPDB quota (tier-4 lookups paused) and threat feeds that
// have not refreshed in over a week (stale tier-2 data), each on its own. Feeds that never
// loaded stay silent - a fresh install's first download may still be
// pending, which is not operator-actionable. It also reports spam source
// reports waiting on a shared mail service list that is not current.
func reputationHealthFindings(ctx context.Context, cfg *config.Config, sdb *store.DB, scanState *state.Store, now time.Time, quotaExhausted bool) []alert.Finding {
	var out []alert.Finding
	disabled := disabledLogicalOwners(cfg)
	quotaActive := cfg.Reputation.AbuseIPDBKey != "" && quotaExhausted
	if _, off := disabled[logicalOwnerReputationQuota]; off {
		clearReputationHealthState(scanState, reputationQuotaStateKey)
	} else if quotaActive {
		detail := "Daily AbuseIPDB query budget reached; uncached AbuseIPDB lookups resume at 00:00 UTC. Local threat DB, rspamd, upstream, and cached scores still apply when configured."
		if sdb != nil {
			if until := sdb.AbuseQuotaExhaustedUntil(); !until.IsZero() && now.Before(until) {
				detail = fmt.Sprintf("API returned a quota error; uncached AbuseIPDB lookups are paused until %s. Local threat DB, rspamd, upstream, and cached scores still apply when configured.", until.UTC().Format(time.RFC3339))
			}
		}
		finding := alert.Finding{
			Severity:  alert.Warning,
			Check:     "reputation_quota_exhausted",
			Message:   "AbuseIPDB quota exhausted: uncached AbuseIPDB lookups are paused",
			Details:   detail,
			Timestamp: now,
		}
		appendReputationHealthFinding(ctx, &out, scanState, logicalOwnerReputationQuota, reputationQuotaStateKey, now, finding)
	} else {
		clearReputationHealthState(scanState, reputationQuotaStateKey)
	}
	feedDetail := ""
	if db := GetThreatDB(); db != nil {
		if stale := db.StaleFeeds(now); len(stale) > 0 {
			feedDetail = "Last successful download: " + strings.Join(stale, ", ")
		} else if lastRefresh := db.LastFeedRefresh(); feedRefreshStale(lastRefresh, now) {
			feedDetail = "Last successful feed update: " + lastRefresh.UTC().Format(time.RFC3339)
		}
	}
	if _, off := disabled[logicalOwnerReputationFeedStale]; off {
		clearReputationHealthState(scanState, reputationFeedStateKey)
	} else if feedDetail != "" {
		finding := alert.Finding{
			Severity:  alert.Warning,
			Check:     "threat_feed_stale",
			Message:   "Threat intelligence feeds stale: reputation matching runs on old data",
			Details:   feedDetail + ". Downloads retry at least once a day; check outbound connectivity to the feed mirrors.",
			Timestamp: now,
		}
		appendReputationHealthFinding(ctx, &out, scanState, logicalOwnerReputationFeedStale, reputationFeedStateKey, now, finding)
	} else {
		clearReputationHealthState(scanState, reputationFeedStateKey)
	}
	if _, off := disabled[logicalOwnerSharedSendersStale]; off {
		clearReputationHealthState(scanState, sharedSendersStateKey)
	} else {
		sharedSendersHealthFinding(ctx, &out, scanState, now)
	}
	return out
}

// sharedSendersHealthFinding warns while spam source reports wait on a shared
// mail service list that should be current by now.
func sharedSendersHealthFinding(ctx context.Context, out *[]alert.Finding, scanState *state.Store, now time.Time) {
	switch SharedSendersHealthAt(now) {
	case SharedSendersStale:
		finding := alert.Finding{
			Severity:  alert.Warning,
			Check:     "shared_senders_stale",
			Message:   "Shared mail service list not current: spam source reports are paused",
			Details:   "Spam source reports wait until CSM can read the sending hosts that Google, Microsoft and the other shared mail services publish. Refreshes retry on their own; the daemon log names the services that failed. Check this host's DNS resolver.",
			Timestamp: now,
		}
		appendReputationHealthFinding(ctx, out, scanState, logicalOwnerSharedSendersStale, sharedSendersStateKey, now, finding)
	case SharedSendersUnknown:
		// Before the detector's first refresh, keep a warning from before a
		// restart, and its reminder, as they are.
		markCheckPartial(ctx, logicalOwnerSharedSendersStale)
	default:
		clearReputationHealthState(scanState, sharedSendersStateKey)
	}
}

func appendReputationHealthFinding(ctx context.Context, out *[]alert.Finding, scanState *state.Store, owner, stateKey string, now time.Time, finding alert.Finding) {
	if scanState != nil {
		emit, err := scanState.ClaimRawTimestamp(stateKey, now, reputationHealthReminder)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reputation: persisting %s reminder: %v\n", finding.Check, err)
		}
		if !emit {
			markCheckPartial(ctx, owner)
			return
		}
	}
	*out = append(*out, finding)
}

func clearReputationHealthState(scanState *state.Store, stateKey string) {
	if scanState == nil {
		return
	}
	if err := scanState.DeleteRawAndSave(stateKey); err != nil {
		fmt.Fprintf(os.Stderr, "reputation: clearing health reminder state %s: %v\n", stateKey, err)
	}
}

func feedRefreshStale(lastRefresh, now time.Time) bool {
	if lastRefresh.IsZero() {
		return false
	}
	lastRefresh = lastRefresh.Round(0)
	now = now.Round(0)
	return !lastRefresh.After(now) && now.Sub(lastRefresh) > 7*24*time.Hour
}

// nextUTCMidnight returns 00:00 UTC on the day after now — the point at
// which AbuseIPDB's daily quota resets.
func nextUTCMidnight(now time.Time) time.Time {
	u := now.UTC()
	return time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
}

// abuseQuotaReady reports whether we may call AbuseIPDB right now. It
// combines the persisted backoff (set when the API returns 429/402) with
// the daily query counter (stops before we approach the free-tier cap).
// Returns true when no bbolt store is available (fallback mode).
func abuseQuotaReady(sdb *store.DB, now time.Time) bool {
	if sdb == nil {
		return true
	}
	if until := sdb.AbuseQuotaExhaustedUntil(); !until.IsZero() && now.Before(until) {
		return false
	}
	if sdb.AbuseQueryCount(now.UTC().Format("2006-01-02")) >= maxDailyAbuseQueries {
		return false
	}
	return true
}

// collectRecentIPs gathers non-infra IPs from multiple log sources.
// Returns map of IP → source description (e.g. "SSH login", "Dovecot IMAP auth failure").
func collectRecentIPs(cfg *config.Config) map[string]string {
	ips, _, _ := collectRecentSightings(context.Background(), cfg, time.Now())
	return ips
}

// sshJournalTail reads sshd's newest n journal entries, oldest first; a
// variable for tests.
var sshJournalTail = func(n int) ([]maillog.Line, error) {
	units, identifiers, rules := SSHJournal()
	return maillog.ReadJournalTail(units, identifiers, rules, n)
}

// reputationViaSSHJournal names the sighting of an address in a login sshd
// recorded in the journal. Unlike an auth log file line, no local user can
// write one.
const reputationViaSSHJournal = "SSH login (journal)"

// reputationSightingWindow is how old a local record may be and still
// corroborate intel.
const reputationSightingWindow = 24 * time.Hour

// collectRecentSightings keeps the legacy surface choice and, separately,
// the strongest surface that can supply evidence. Rewritten HTTP logs can
// report an address without displacing a direct sighting from another log;
// rewritten names the addresses such a log reported.
// The kept record is that surface's newest within the sighting window. A
// record its log dates before the window nominates nothing: the finding
// would carry no sighting, and a legacy response would still act on it.
func collectRecentSightings(ctx context.Context, cfg *config.Config, now time.Time) (ips map[string]string, records map[string]scanRecord, rewritten map[string]bool) {
	ips, records, rewritten = make(map[string]string), make(map[string]scanRecord), make(map[string]bool)
	surfaces := make(map[string]string)
	oldest := now.Add(-reputationSightingWindow)
	recent := func(at time.Time) bool { return !at.Before(oldest) && !at.After(now) }
	stale := func(r scanRecord) bool { return !r.at.IsZero() && r.at.Before(oldest) }
	add := func(ip, source string, r scanRecord) {
		if stale(r) {
			return
		}
		addIfNotInfra(ips, ip, source, cfg)
		previous := surfaces[ip]
		if !addIfNotInfra(surfaces, ip, source, cfg) {
			return
		}
		if previous != source {
			// A stronger surface replaced the earlier one and its record.
			delete(records, ip)
		}
		// Dated within the window, and never after the scan itself: the
		// shared skew for scan records does not apply to a sighting.
		if recent(r.at) {
			keepNewest(records, ip, r, now)
		}
	}
	info := platform.Detect()
	tail := func(path string, lines int) []syslogRecord {
		records, err := tailFileRecordsChecked(path, lines)
		markScanReadError(ctx, "ip_reputation", err)
		return records
	}

	// SSH logins. Where syslog goes through journald, from the entries
	// sshd's privileged process wrote; the auth log file then only copies
	// them, next to lines any local user can add. Otherwise from that file,
	// whose path differs by OS family (secure vs auth.log).
	if sshLoginsFromJournal.Load() {
		_, _, rules := SSHJournal()
		lines, err := sshJournalTail(50)
		if err != nil {
			markCheckIncomplete(ctx, "ip_reputation")
			csmlog.Warn("reputation: reading sshd journal entries failed", "err", err)
		}
		// keepNewest retains the first journal cursor on a timestamp tie.
		for _, line := range slices.Backward(lines) {
			// A quiet journal can retain old logins indefinitely. Even an
			// unstamped nomination can trigger a legacy block.
			if !recent(line.Position.ObservedAt) || !maillog.TrustedLine(line, rules) {
				continue
			}
			if _, ip, _, ok := sshAcceptedRecord(strings.Fields(line.Message)); ok {
				add(ip, reputationViaSSHJournal, scanRecord{stream: line.Position.Stream, cursor: line.Position.Cursor, at: line.Position.ObservedAt})
			}
		}
	} else {
		for _, rec := range tail(info.AuthLogPath(), 50) {
			if !strings.Contains(rec.text, "Accepted") {
				continue
			}
			if _, ip, _, ok := sshAcceptedRecord(strings.Fields(rec.text)); ok {
				at, _ := syslogLineTime(rec.text, now)
				add(ip, "SSH login", scanned(rec, at))
			}
		}
	}

	// Web server access logs, platform-detected (Apache/Nginx/LiteSpeed).
	for _, path := range info.AccessLogPaths {
		if path == "" || isWHMAccessLog(path) {
			continue
		}
		records := tail(path, 100)
		// All records in this read share one flush deadline, independent of
		// the request timestamps or time spent evaluating earlier records.
		seenAt := webPeerClock()
		for _, rec := range records {
			if ip := firstField(rec.text); ip != "" {
				if CurrentHTTPRewrite().State != RewriteNone {
					r := accessLogSighting(rec, ip, cfg)
					if stale(r) {
						continue
					}
					// The peer log can still show the address connected
					// for itself.
					if !r.at.IsZero() && webPeerDirect(ip, r.at, seenAt) {
						add(ip, "HTTP request", r)
						continue
					}
					addIfNotInfra(ips, ip, "HTTP request", cfg)
					rewritten[ip] = true
					continue
				}
				add(ip, "HTTP request", accessLogSighting(rec, ip, cfg))
			}
		}
	}

	// Dovecot - IMAP/POP3 auth failures.
	if mailLog := reputationMailLogPath(cfg, info); mailLog != "" {
		for _, rec := range tail(mailLog, 50) {
			msg, _, _ := strings.Cut(DovecotLoginMessage(rec.text), "user=<")
			if strings.Contains(msg, "auth failed") || strings.Contains(msg, "Aborted login") {
				if ip := DovecotRemoteIP(rec.text); ip != "" {
					at, _ := syslogLineTime(rec.text, now)
					add(ip, reputationViaMailLogin, scanned(rec, at))
				}
			}
		}
	}

	if info.IsCPanel() {
		// Service-subdomain records cannot nominate an address for an IP
		// lookup, even when a malformed suffix prevents full parsing.
		for _, rec := range tail(reputationWHMAccessLog, 100) {
			if fields := strings.Fields(rec.text); len(fields) > 1 && fields[1] == "proxy" {
				continue
			}
			if ip := firstField(rec.text); ip != "" {
				at, _ := CPanelAccessLogTime(rec.text)
				// A trusted proxy in front of cpsrvd is not the visitor.
				r := scanned(rec, at)
				if IsTrustedProxy(ip, cfg) {
					r = scanRecord{}
				}
				add(ip, "cPanel/WHM access", r)
			}
		}
	}

	if shouldCollectEximMainlog(info) {
		for _, rec := range tail(reputationEximMainlog, 50) {
			// Only the failure or rejection record names the client: the
			// same wording in a subject or greeting is client text.
			line := rec.text
			ip := eximlog.AuthFailure(line).ClientIP
			if ip == "" && strings.Contains(line, " rejected RCPT ") {
				if r, ok := mailstats.ParseReject(line, time.UTC, time.Time{}); ok && r.Command == "RCPT" {
					ip = r.IP
				}
			}
			if ip != "" {
				// A stamp without a zone is in the scan clock's zone, as for syslog.
				at, _ := eximlog.LineTime(line, now.Location())
				add(ip, "SMTP auth failure", scanned(rec, at))
			}
		}
	}

	// Rewritten HTTP nominations do not enter surfaces. They can outrank a
	// writable nomination in ips, but must never borrow its record as proof
	// that the address connected. Keep independently trusted records intact.
	for ip := range records {
		if writableSighting(surfaces[ip]) && !writableSighting(ips[ip]) {
			delete(records, ip)
		}
	}
	return ips, records, rewritten
}

// accessLogSighting is the record of an access-log line its parser reads as
// a request from ip itself. A trusted proxy's own address is never a
// sighting: the requests it carries are its clients'. The caller excludes
// web servers that replace the peer address they log.
func accessLogSighting(rec syslogRecord, ip string, cfg *config.Config) scanRecord {
	parsed, ok := parseAccessLogRecord(rec.text)
	if !ok || parsed.RemoteIP != ip || IsTrustedProxy(parsed.RemoteIP, cfg) {
		return scanRecord{}
	}
	return scanned(rec, parsed.Time)
}

// stampReputationSightings names each reputation finding's local sighting
// as its observation: intel plus a recent local record of the address make
// derived evidence. A finding without such a record names none and mints
// nothing. One a rewritten web log reported is read as that log's client,
// so admission refuses it for the rewrite rather than for a missing record.
func stampReputationSightings(findings []alert.Finding, records map[string]scanRecord, rewritten map[string]bool, sources map[string]string) {
	for i := range findings {
		if findings[i].Check != "ip_reputation" {
			continue
		}
		if r, ok := records[findings[i].SourceIP]; ok {
			r.kind = admission.AttributionDerived
			r.stamp(&findings[i], checkpolicy.ProducerReputationScan)
			// The claim lasts one cache period past the sighting, not past
			// this scan: a rescan of the record must mint the same evidence.
			if intel := findings[i].Intel; intel != nil {
				if !intel.Expires.After(r.at) {
					findings[i].Observation = alert.Observation{}
				} else if limit := r.at.Add(cacheExpiry); intel.Expires.After(limit) {
					intel.Expires = limit
				}
			}
		} else if rewritten[findings[i].SourceIP] {
			findings[i].Attribution = admission.AttributionHTTPPeer
		}
		// A feed match cannot authenticate the syslog line that nominated
		// this address. Keep its origin even without a dated observation,
		// so legacy responses also refuse it.
		switch sources[findings[i].SourceIP] {
		case "SSH login":
			findings[i].Observation.Producer = string(checkpolicy.ProducerSSHLoginScan)
		case reputationViaMailLogin:
			findings[i].Observation.Producer = string(checkpolicy.ProducerMailLog)
		}
	}
}

// recentlyAuthenticated reports whether ip logged in to a mailbox or cPanel in
// the last day, as the service recorded it. A source that holds valid
// credentials is a real customer, not a drive-by scanner: a threat-feed match
// on such an IP is almost always a recycled dynamic/CGNAT address rather than
// the attacker the feed once listed. Residential ISPs rotate these pools
// aggressively, so an IP an attacker used last week routinely lands on a
// paying customer this week.
//
// Successful SSH logins are deliberately excluded: a clean SSH auth from a
// feed-listed IP is itself a red flag (a cracked or attacker-controlled host),
// and collectRecentIPs already surfaces those IPs precisely so their reputation
// is checked. Authenticated attackers (compromised accounts) remain covered
// by the brute-force, compromise, and account-takeover detectors, which do not
// honour this exemption. A mail log file line is never such a login: any local
// user can write one.
func recentlyAuthenticated(ip string, now time.Time) bool {
	lookup := trustedMailLogin.Load()
	return lookup != nil && (*lookup)(ip, now.Add(-trustedLoginExcuse))
}

// trustedLoginExcuse is how recent a customer's mail or cPanel login must be
// to excuse its address.
const trustedLoginExcuse = 24 * time.Hour

// trustedMailLogin reports whether ip logged in to a mail service or cPanel
// since the given time, as the service's own log or journal recorded it. The daemon
// sets it; a mail log file line, which any local user can write, never
// counts, and without it no address is excused.
var trustedMailLogin atomic.Pointer[func(ip string, since time.Time) bool]

// SetTrustedMailLoginLookup installs the daemon's trusted mail login lookup.
func SetTrustedMailLoginLookup(f func(ip string, since time.Time) bool) {
	if f == nil {
		trustedMailLogin.Store(nil)
		return
	}
	trustedMailLogin.Store(&f)
}

func reputationMailLogPath(cfg *config.Config, info platform.Info) string {
	if cfg == nil {
		return info.MailLogPath()
	}
	if cfg.MailLogs.Source == "journal" {
		return ""
	}
	if cfg.MailLogs.File != "" {
		return cfg.MailLogs.File
	}
	return info.MailLogPath()
}

func isWHMAccessLog(path string) bool {
	return filepath.Clean(path) == reputationWHMAccessLog
}

func shouldCollectEximMainlog(info platform.Info) bool {
	if info.IsCPanel() {
		return true
	}
	if _, err := osFS.Stat(reputationEximMainlog); err != nil {
		return !os.IsNotExist(err)
	}
	return true
}

// addIfNotInfra records source as ip's surface unless ip is local or
// infrastructure, and reports whether source is ip's surface afterwards.
func addIfNotInfra(ips map[string]string, ip, source string, cfg *config.Config) bool {
	if ip == "" || IsLocalOrInfraIP(ip, cfg) {
		return false
	}
	// One address can appear on several surfaces in the same scan.
	current, exists := ips[ip]
	if !exists || sightingOutranks(source, current) {
		ips[ip] = source
	}
	return ips[ip] == source
}

// sightingOutranks reports whether source replaces current as an address's
// surface. A log the service wrote outranks one any local user can write, so
// a forged line cannot make the finding alert-only. Otherwise the stronger
// sighting wins, so an earlier passive web request cannot hide a later
// authentication attack and downgrade the resulting finding.
func sightingOutranks(source, current string) bool {
	if writableSighting(source) != writableSighting(current) {
		return writableSighting(current)
	}
	return reputationSightingSeverity(source) > reputationSightingSeverity(current)
}

// writableSighting reports whether source is a log file any local user can
// write under any program name.
func writableSighting(source string) bool {
	return source == "SSH login" || source == reputationViaMailLogin
}

func firstField(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	ip := fields[0]
	// Validate it looks like an IP (v4 or v6)
	if strings.Count(ip, ".") == 3 || strings.Contains(ip, ":") {
		return ip
	}
	return ""
}

func extractIPAfterKeyword(line, keyword string) string {
	idx := strings.Index(line, keyword)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(keyword):]
	rest = strings.TrimLeft(rest, " =")
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	if ip, ok := netutil.ParseIPToken(fields[0]); ok {
		return ip
	}
	return ""
}

// loadAllBlockedIPs returns all IPs currently blocked in CSM.
// It reads firewall state through osFS so tests can inject a filesystem,
// then merges the legacy blocked_ips.json file.
func loadAllBlockedIPs(statePath string) map[string]bool {
	blocked := make(map[string]bool)
	unverified := make(map[string]bool)

	// Read the authoritative firewall engine state. The engine persists
	// every block to firewall/state.json; the parallel bbolt fw:blocked
	// bucket is written only at migration, so reading it would return a
	// frozen snapshot that misses live blocks.
	fwPath := filepath.Join(statePath, "firewall", "state.json")
	if fwData, err := osFS.ReadFile(fwPath); err == nil {
		var fwState struct {
			Blocked []struct {
				IP         string    `json:"ip"`
				ExpiresAt  time.Time `json:"expires_at"`
				Unverified bool      `json:"unverified"`
			} `json:"blocked"`
		}
		if uerr := json.Unmarshal(fwData, &fwState); uerr != nil {
			fmt.Fprintf(os.Stderr, "reputation: %s is corrupt, alert suppression degraded: %v\n", fwPath, uerr)
		} else {
			now := time.Now()
			for _, entry := range fwState.Blocked {
				// An unverified row's effect is unproven; it is not a block.
				if entry.Unverified {
					if ip := net.ParseIP(entry.IP); ip != nil {
						unverified[ip.String()] = true
					}
				} else if entry.ExpiresAt.IsZero() || now.Before(entry.ExpiresAt) {
					blocked[entry.IP] = true
				}
			}
		}
	}

	// Also read from blocked_ips.json (legacy CSM auto-block)
	type blockedEntry struct {
		IP        string    `json:"ip"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	type blockFile struct {
		IPs     []blockedEntry `json:"ips"`
		Pending []struct {
			IP string `json:"ip"`
		} `json:"pending,omitempty"`
	}

	legacyPath := filepath.Join(statePath, "blocked_ips.json")
	data, err := osFS.ReadFile(legacyPath)
	if err == nil {
		var bf blockFile
		if uerr := json.Unmarshal(data, &bf); uerr != nil {
			fmt.Fprintf(os.Stderr, "reputation: %s is corrupt, alert suppression degraded: %v\n", legacyPath, uerr)
		} else {
			now := time.Now()
			for _, entry := range bf.IPs {
				if now.Before(entry.ExpiresAt) {
					blocked[entry.IP] = true
				}
			}
			for _, entry := range bf.Pending {
				blocked[entry.IP] = true
			}
		}
	}

	// A stale legacy tracker cannot prove an unresolved firewall effect.
	for ip := range blocked {
		if parsed := net.ParseIP(ip); parsed != nil && unverified[parsed.String()] {
			delete(blocked, ip)
		}
	}
	return blocked
}

var (
	errAbuseRateLimited   = errors.New("429 rate limited")
	errAbuseQuotaExceeded = errors.New("402 quota exceeded")
)

// queryAbuseIPDB returns (score, category, error).
// Returns specific errors for rate limiting (429) and quota exhaustion (402).
func queryAbuseIPDB(client *http.Client, ip, apiKey string, work *reputationQueryWork) (score int, category string, err error) {
	req, err := http.NewRequest("GET", abuseIPDBEndpoint+"?ipAddress="+url.QueryEscape(ip)+"&maxAgeInDays=90", nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := remotedata.Do(client, req)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		work.cleanup(err)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == 429 {
		return 0, "", errAbuseRateLimited
	}
	if resp.StatusCode == 402 {
		return 0, "", errAbuseQuotaExceeded
	}
	if resp.StatusCode != 200 {
		return 0, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	work.parsing()
	result, err := remotedata.AbuseIPDB(context.Background(), resp.Body)
	if errors.Is(err, remotedata.ErrTooLarge) {
		return 0, "", errServiceReplyTooLarge
	}
	if err != nil {
		return 0, "", err
	}
	if result.Error != "" {
		return 0, "", fmt.Errorf("API error: %s", result.Error)
	}

	category = result.UsageType
	if result.ISP != "" {
		category += " (" + result.ISP + ")"
	}
	if result.TotalReports > 0 {
		category += fmt.Sprintf(", %d reports", result.TotalReports)
	}

	return result.Score, category, nil
}

func abuseQuotaError(err error) bool {
	return errors.Is(err, errAbuseRateLimited) || errors.Is(err, errAbuseQuotaExceeded)
}

// cleanCache removes expired entries and caps at maxCacheEntries.
func cleanCache(cache *reputationCache) {
	// When using bbolt store, delegate cleanup to store methods, then
	// mirror the prune on the in-memory view: entries deleted only in
	// bbolt would linger in the map and could be pushed back by a save.
	if sdb := store.Global(); sdb != nil {
		sdb.CleanExpiredReputation(cacheExpiry)
		sdb.EnforceReputationCap(maxCacheEntries)
	}
	pruneCacheEntries(cache)
}

// pruneCacheEntries drops expired entries from the in-memory map and
// enforces the size cap, evicting oldest first.
func pruneCacheEntries(cache *reputationCache) {
	now := time.Now()

	// Remove expired entries - use same expiry as cache freshness check
	for ip, entry := range cache.Entries {
		if now.Sub(entry.CheckedAt) > cacheExpiry {
			cache.remove(ip)
		}
	}

	// Cap at max entries - remove oldest if over limit
	if len(cache.Entries) > maxCacheEntries {
		type aged struct {
			ip  string
			age time.Duration
		}
		entries := make([]aged, 0, len(cache.Entries))
		for ip, entry := range cache.Entries {
			entries = append(entries, aged{ip, now.Sub(entry.CheckedAt)})
		}
		// Sort by age descending (oldest first)
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].age > entries[j].age
		})
		// Remove oldest until under limit
		for i := 0; i < len(entries)-maxCacheEntries; i++ {
			cache.remove(entries[i].ip)
		}
	}
}

func loadReputationCache(statePath string) *reputationCache {
	cache := &reputationCache{
		Entries: make(map[string]*reputationEntry),
		dirty:   make(map[string]bool),
		removed: make(map[string]bool),
	}

	// Try bbolt store first - after migration the flat file is renamed to .bak.
	if sdb := store.Global(); sdb != nil {
		for ip, entry := range sdb.AllReputation() {
			cache.Entries[ip] = &reputationEntry{
				Score:     entry.Score,
				Category:  entry.Category,
				CheckedAt: entry.CheckedAt,
			}
		}
		return cache
	}

	// Fallback: flat-file JSON (pre-migration).
	data, err := osFS.ReadFile(filepath.Join(statePath, reputationCacheFile))
	if err == nil {
		_ = json.Unmarshal(data, cache)
		if cache.Entries == nil {
			cache.Entries = make(map[string]*reputationEntry)
		}
	}
	return cache
}

func saveReputationCache(statePath string, cache *reputationCache) bool {
	if sdb := store.Global(); sdb != nil {
		changed := cache.changedEntries()
		if len(changed) == 0 && len(cache.removed) == 0 {
			return true
		}
		if err := sdb.ApplyReputationChanges(changed, cache.removed); err != nil {
			// Keep the pending marks so a later save can retry the flush.
			return false
		}
		clear(cache.dirty)
		clear(cache.removed)
		return true
	}

	// Fallback: flat-file JSON.
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return false
	}
	tmpPath := filepath.Join(statePath, reputationCacheFile+".tmp")
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return false
	}
	return os.Rename(tmpPath, filepath.Join(statePath, reputationCacheFile)) == nil
}

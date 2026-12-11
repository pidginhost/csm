package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	upstreamMaxResponseBytes = 1 << 20

	// defaultMaxCacheEntries caps the per-IP score cache so a sustained
	// flood of unique attacker IPs cannot grow the map without bound.
	// Once the cap is reached, expired entries are pruned first; if the
	// cap is still exceeded the oldest entry (by expires) is evicted.
	defaultMaxCacheEntries = 10000

	// defaultBreakerTrip is the number of consecutive upstream failures
	// after which the source short-circuits subsequent Score calls.
	defaultBreakerTrip = 5

	// defaultBreakerCooldown is how long the breaker stays open before
	// allowing a probe call through.
	defaultBreakerCooldown = 60 * time.Second
)

// UpstreamConfig configures the HTTP threat-intel client. TokenEnv reads
// the process environment before each HTTP request. External environment
// changes require a daemon restart.
type UpstreamConfig struct {
	URL      string
	Token    string
	TokenEnv string
	CacheTTL time.Duration
	Timeout  time.Duration
}

// UpstreamSource queries a panel-side TI cache. The wire contract is
// documented in docs/src/upstream-threat-intel-contract.md.
//
//	GET <URL>/lookup?ip=<ip>
//	Authorization: Bearer <token>     (omitted if no token resolved)
//
//	200 OK
//	{"ip":"1.2.3.4","score":75,"source":"upstream","ttl_sec":900}
//
// Errors of any flavour (network, 4xx, 5xx, malformed JSON) propagate
// up - the aggregator treats them as "no signal" rather than fatal.
type UpstreamSource struct {
	cfg    UpstreamConfig
	client *http.Client

	mu    sync.RWMutex
	cache map[string]upstreamEntry

	// maxCacheEntries caps the in-memory score cache. Exposed for tests
	// that want to validate eviction without staging 10k entries.
	maxCacheEntries int

	// breakerMu guards the circuit-breaker state below.
	breakerMu         sync.Mutex
	consecutiveErrors int
	breakerOpenedAt   time.Time
	breakerProbe      bool
	breakerTrip       int
	breakerCooldown   time.Duration

	// Per-source counters back MetricsSnapshot. Package-level metrics use
	// process-wide counters because reputation checks rebuild this source.
	cacheHitsTotal       atomic.Int64
	cacheMissesTotal     atomic.Int64
	backendFailuresTotal atomic.Int64
}

type upstreamEntry struct {
	score   int
	expires time.Time
}

// upstreamResponse mirrors the documented panel response shape.
type upstreamResponse struct {
	IP     string `json:"ip"`
	Score  int    `json:"score"`
	Source string `json:"source,omitempty"`
	TTLSec int64  `json:"ttl_sec,omitempty"`
}

func NewUpstreamSource(cfg UpstreamConfig) *UpstreamSource {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 15 * time.Minute
	}
	return &UpstreamSource{
		cfg:             cfg,
		client:          &http.Client{Timeout: cfg.Timeout},
		cache:           make(map[string]upstreamEntry),
		maxCacheEntries: defaultMaxCacheEntries,
		breakerTrip:     defaultBreakerTrip,
		breakerCooldown: defaultBreakerCooldown,
	}
}

func (u *UpstreamSource) Name() string { return "upstream" }

// resolveToken reads TokenEnv (if set) at query time, falling back to the
// static token. External environment changes require a daemon restart.
func (u *UpstreamSource) resolveToken() string {
	if u.cfg.TokenEnv != "" {
		if v := os.Getenv(u.cfg.TokenEnv); v != "" {
			return v
		}
	}
	return u.cfg.Token
}

func (u *UpstreamSource) Score(ctx context.Context, ip string) (int, error) {
	score, _, err := u.scoreWithExpiry(ctx, ip)
	return score, err
}

func (u *UpstreamSource) scoreWithExpiry(ctx context.Context, ip string) (int, time.Time, error) {
	if v, ok := u.cacheGet(ip); ok {
		u.cacheHitsTotal.Add(1)
		upstreamMetrics.cacheHitsTotal.Add(1)
		return v.score, v.expires, nil
	}
	u.cacheMissesTotal.Add(1)
	upstreamMetrics.cacheMissesTotal.Add(1)
	if open, until := u.breakerOpen(); open {
		if until.IsZero() {
			return 0, time.Time{}, fmt.Errorf("upstream breaker probe already running")
		}
		return 0, time.Time{}, fmt.Errorf("upstream breaker open for %s", time.Until(until).Round(time.Second))
	}

	endpoint, err := u.lookupEndpoint(ip)
	if err != nil {
		return 0, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	if tok := u.resolveToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := u.client.Do(req)
	if err != nil {
		u.breakerObserve(false)
		return 0, time.Time{}, fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		u.breakerObserve(false)
		fmt.Fprintf(os.Stderr, "upstream threat-intel: HTTP %d for %s\n", resp.StatusCode, ip)
		return 0, time.Time{}, fmt.Errorf("upstream HTTP %d", resp.StatusCode)
	}
	var body upstreamResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, upstreamMaxResponseBytes)).Decode(&body); err != nil {
		u.breakerObserve(false)
		return 0, time.Time{}, fmt.Errorf("upstream decode: %w", err)
	}
	if normalizeIP(body.IP) != normalizeIP(ip) {
		u.breakerObserve(false)
		return 0, time.Time{}, fmt.Errorf("upstream response ip mismatch: got %q want %q", body.IP, ip)
	}
	if body.Score < 0 || body.Score > 100 {
		u.breakerObserve(false)
		return 0, time.Time{}, fmt.Errorf("upstream score out of range: %d", body.Score)
	}

	u.breakerObserve(true)
	// The response may shorten the cache lifetime, never extend it past the
	// operator's cache_ttl: an unbounded ttl_sec pinned a score for as long
	// as the daemon ran.
	ttl := u.cfg.CacheTTL
	if body.TTLSec > 0 && body.TTLSec <= int64(ttl/time.Second) {
		ttl = time.Duration(body.TTLSec) * time.Second
	}
	entry := upstreamEntry{score: body.Score, expires: time.Now().Add(ttl)}
	u.cachePut(ip, entry)
	return entry.score, entry.expires, nil
}

// breakerOpen reports whether the circuit breaker is currently open.
// When open and the cooldown has elapsed, the breaker transitions to a
// half-open state by clearing the timestamp so one probe call may pass.
func (u *UpstreamSource) breakerOpen() (bool, time.Time) {
	u.breakerMu.Lock()
	defer u.breakerMu.Unlock()
	if u.breakerOpenedAt.IsZero() {
		return false, time.Time{}
	}
	until := u.breakerOpenedAt.Add(u.breakerCooldown)
	if time.Now().Before(until) {
		return true, until
	}
	if u.breakerProbe {
		return true, time.Time{}
	}
	u.breakerProbe = true
	return false, time.Time{}
}

func (u *UpstreamSource) resetBreakerLocked() {
	u.consecutiveErrors = 0
	u.breakerProbe = false
	u.breakerOpenedAt = time.Time{}
}

func (u *UpstreamSource) recordBreakerFailureLocked(now time.Time) {
	u.breakerProbe = false
	u.consecutiveErrors++
	if u.breakerTrip > 0 && u.consecutiveErrors >= u.breakerTrip {
		u.breakerOpenedAt = now
	}
}

func (u *UpstreamSource) closeExpiredBreakerLocked(now time.Time) {
	if !u.breakerOpenedAt.IsZero() && now.Sub(u.breakerOpenedAt) >= u.breakerCooldown && !u.breakerProbe {
		u.breakerOpenedAt = time.Time{}
	}
}

// breakerObserve records the outcome of an upstream call so the
// breaker can trip after enough consecutive failures or reset on a
// successful response.
func (u *UpstreamSource) breakerObserve(success bool) {
	u.breakerMu.Lock()
	defer u.breakerMu.Unlock()
	if success {
		u.resetBreakerLocked()
		return
	}
	u.backendFailuresTotal.Add(1)
	upstreamMetrics.backendFailuresTotal.Add(1)
	now := time.Now()
	u.closeExpiredBreakerLocked(now)
	u.recordBreakerFailureLocked(now)
}

// MetricsSnapshot returns this source's cache-hit, cache-miss, and
// backend-failure counters. Safe to call from any goroutine.
func (u *UpstreamSource) MetricsSnapshot() (cacheHits, cacheMisses, backendFailures int64) {
	return u.cacheHitsTotal.Load(), u.cacheMissesTotal.Load(), u.backendFailuresTotal.Load()
}

// BreakerOpen reports whether the circuit breaker is currently in the
// open state (refusing calls). Read-only.
func (u *UpstreamSource) BreakerOpen() bool {
	u.breakerMu.Lock()
	defer u.breakerMu.Unlock()
	if u.breakerOpenedAt.IsZero() {
		return false
	}
	return time.Now().Before(u.breakerOpenedAt.Add(u.breakerCooldown))
}

func (u *UpstreamSource) lookupEndpoint(ip string) (string, error) {
	endpoint, err := url.Parse(u.cfg.URL)
	if err != nil {
		return "", fmt.Errorf("parsing upstream URL: %w", err)
	}
	if endpoint.Scheme != "http" && endpoint.Scheme != "https" {
		return "", fmt.Errorf("upstream URL must use http or https")
	}
	if endpoint.Host == "" {
		return "", fmt.Errorf("upstream URL must include host")
	}
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/lookup"
	endpoint.Fragment = ""
	q := endpoint.Query()
	q.Set("ip", normalizeIP(ip))
	endpoint.RawQuery = q.Encode()
	return endpoint.String(), nil
}

func (u *UpstreamSource) cacheGet(ip string) (upstreamEntry, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	e, ok := u.cache[ip]
	if !ok || !time.Now().Before(e.expires) {
		return upstreamEntry{}, false
	}
	return e, true
}

func (u *UpstreamSource) cachePut(ip string, entry upstreamEntry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.cache[ip] = entry
	u.evictLocked()
}

// evictLocked drops expired entries first, then evicts the oldest
// (smallest expires) until size is within maxCacheEntries. Caller
// must hold u.mu.
func (u *UpstreamSource) evictLocked() {
	if u.maxCacheEntries <= 0 || len(u.cache) <= u.maxCacheEntries {
		return
	}
	now := time.Now()
	for k, e := range u.cache {
		if now.After(e.expires) {
			delete(u.cache, k)
		}
	}
	for len(u.cache) > u.maxCacheEntries {
		var oldestKey string
		var oldestAt time.Time
		first := true
		for k, e := range u.cache {
			if first || e.expires.Before(oldestAt) {
				oldestKey = k
				oldestAt = e.expires
				first = false
			}
		}
		delete(u.cache, oldestKey)
	}
}

// cacheLen is exposed for tests to inspect cache size without exposing
// the underlying map.
func (u *UpstreamSource) cacheLen() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.cache)
}

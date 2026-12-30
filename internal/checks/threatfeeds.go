package checks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/store"
)

// ThreatDB is a local IP reputation database built from:
// 1. CSM's own block history (permanent)
// 2. Public threat intelligence feeds (updated daily)
// 3. AbuseIPDB as fallback for unknown IPs
type ThreatDB struct {
	// writeMu orders local threat mutations across persistence and publication.
	// Lookup and config reload use mu only; applied batches persist outside it.
	writeMu       sync.Mutex
	mu            sync.RWMutex
	badIPs        map[string]string              // ip -> source/reason
	badIPExpiry   map[string]time.Time           // ip -> temp-entry expiry; absent = permanent
	operatorTemp  map[string]bool                // timed operator evidence, including when no store is open
	badNets       []*net.IPNet                   // flat CIDR list for Lookup, rebuilt from feedNets
	feedIPs       map[string]map[string]struct{} // feed name -> IPs, so overlapping feeds retain ownership
	feedNets      map[string][]*net.IPNet        // feed name -> CIDRs, so a failed feed keeps coverage
	feedUpdated   map[string]time.Time           // feed name -> last successful download
	whitelist     map[string]bool                // operator-managed (persisted) IPs to never flag
	whitelistMeta map[string]*whitelistEntry     // expiry metadata
	// A partial startup read cannot establish that an address is absent.
	whitelistReadFailed bool
	// configWhitelist mirrors reputation.whitelist from csm.yaml. It is
	// replaced wholesale on config reload and never persisted, so the
	// file stays the source of truth for these entries.
	configWhitelist map[string]bool
	lastUpdate      time.Time
	dbPath          string

	// Stats for WebUI
	PermanentCount int
	FeedIPCount    int
	FeedNetCount   int
	LastFeedUpdate time.Time
	LastUpdated    time.Time // tracks when feeds were last successfully loaded
}

var (
	globalThreatDB *ThreatDB
	threatDBOnce   sync.Once
)

// Minimum expected entries per feed - alerts if feed returns less (corrupted/down)
var feedMinEntries = map[string]int{
	"spamhaus-drop": 50,
	"blocklist-de":  1000,
	"cins-army":     5000,
}

// Free public threat intelligence feeds
var threatFeeds = []struct {
	name string
	url  string
}{
	{"spamhaus-drop", "https://www.spamhaus.org/drop/drop.txt"},
	{"blocklist-de", "https://lists.blocklist.de/lists/all.txt"},
	{"cins-army", "https://cinsscore.com/list/ci-badguys.txt"},
}

// InitThreatDB initializes the global threat database.
func InitThreatDB(statePath string, whitelistIPs []string) *ThreatDB {
	threatDBOnce.Do(func() {
		db := &ThreatDB{
			badIPs:          make(map[string]string),
			badIPExpiry:     make(map[string]time.Time),
			whitelist:       make(map[string]bool),
			configWhitelist: configWhitelistSet(whitelistIPs),
			dbPath:          filepath.Join(statePath, "threat_db"),
		}
		_ = os.MkdirAll(db.dbPath, 0700)
		db.loadPermanentBlocklist()
		db.loadPersistedWhitelist()
		db.loadFeedCache()
		globalThreatDB = db
	})
	return globalThreatDB
}

// GetThreatDB returns the global threat database.
func GetThreatDB() *ThreatDB {
	return globalThreatDB
}

// SetGlobalThreatDBForTest installs a freshly-constructed threat DB rooted at
// statePath, bypassing the once-guard, and returns a function that restores the
// previous global. For tests only: lets a test exercise the threat-DB path
// without permanently polluting the global for order-dependent tests.
func SetGlobalThreatDBForTest(statePath string) func() {
	prev := globalThreatDB
	db := &ThreatDB{
		badIPs:          make(map[string]string),
		badIPExpiry:     make(map[string]time.Time),
		whitelist:       make(map[string]bool),
		configWhitelist: make(map[string]bool),
		dbPath:          filepath.Join(statePath, "threat_db"),
	}
	_ = os.MkdirAll(db.dbPath, 0700)
	globalThreatDB = db
	return func() { globalThreatDB = prev }
}

// ClearGlobalThreatDBForTest unsets the global threat DB, as before the
// daemon initializes it, and returns a function that restores it.
func ClearGlobalThreatDBForTest() func() {
	prev := globalThreatDB
	globalThreatDB = nil
	return func() { globalThreatDB = prev }
}

func configWhitelistSet(ips []string) map[string]bool {
	set := make(map[string]bool, len(ips))
	for _, raw := range ips {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			set[ip.String()] = true
		}
	}
	return set
}

// SetConfigWhitelist replaces the entries that come from reputation.whitelist
// in csm.yaml. Called on config reload; the hot-reload path reported success
// for that field while lookups kept honouring the startup list. Operator-
// managed entries added at runtime are untouched.
func (db *ThreatDB) SetConfigWhitelist(ips []string) {
	db.mu.Lock()
	db.configWhitelist = configWhitelistSet(ips)
	db.mu.Unlock()
}

// IsConfigWhitelisted reports whether ip is managed by reputation.whitelist.
// Runtime removal must not claim to remove these entries because the config
// remains authoritative and restores them on reload.
func (db *ThreatDB) IsConfigWhitelisted(ip string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.configWhitelist[ip]
}

// ThreatMatch describes why an IP is flagged: which source named it, and
// whether that evidence is permanent (re-flags the address on every future
// sighting) or lapses with the block that recorded it.
type ThreatMatch struct {
	Source    string
	Permanent bool
	ExpiresAt time.Time // zero unless the entry lapses
}

// Lookup checks if an IP is in the local threat database.
// Returns (source, true) if found, ("", false) if unknown.
// Whitelisted IPs always return false.
func (db *ThreatDB) Lookup(ip string) (string, bool) {
	match, ok := db.LookupMatch(ip)
	return match.Source, ok
}

// LookupMatch is Lookup plus the lifetime of the matched evidence, so the
// Web UI can explain why an unblocked IP still scores as malicious.
func (db *ThreatDB) LookupMatch(ip string) (ThreatMatch, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()

	// Never flag whitelisted IPs
	if db.whitelist[ip] || db.configWhitelist[ip] {
		return ThreatMatch{}, false
	}

	// Check exact IP match. Lapsed temp entries no longer count as
	// evidence: honouring them here is what turned every temporary
	// auto-block into a forever re-flag loop. The leftover row is
	// removed by the periodic prune; until then, fall through to the
	// feed data and CIDR ranges.
	if source, ok := db.badIPs[ip]; ok {
		exp, hasExp := db.badIPExpiry[ip]
		if !hasExp {
			// Feed-owned entries are refreshed from upstream, so only local
			// rows (operator or legacy) count as permanent local evidence.
			return ThreatMatch{Source: source, Permanent: !isFeedSourceName(source)}, true
		}
		if time.Now().Before(exp) {
			return ThreatMatch{Source: source, ExpiresAt: exp}, true
		}
		if feed, ok := db.feedSourceLocked(ip); ok {
			return ThreatMatch{Source: feed}, true
		}
	}

	parsed := net.ParseIP(ip)
	if parsed != nil {
		// Workers return canonical feed keys even for mapped IPv4 and
		// alternate spellings of IPv6. Local entries keep their exact keys.
		if canonical := parsed.String(); canonical != ip {
			if db.whitelist[canonical] || db.configWhitelist[canonical] {
				return ThreatMatch{}, false
			}
			if feed, ok := db.feedSourceLocked(canonical); ok {
				return ThreatMatch{Source: feed}, true
			}
		}
		for _, cidr := range db.badNets {
			if cidr.Contains(parsed) {
				return ThreatMatch{Source: "threat-feed-cidr"}, true
			}
		}
	}

	return ThreatMatch{}, false
}

// AddPermanent adds an IP to the permanent local blocklist.
// Called for deliberate operator blocks - persists across restarts and
// never expires. Upgrades an existing temp entry to permanent.
func (db *ThreatDB) AddPermanent(ip, reason string) {
	_, _ = db.addPermanent(ip, reason)
}

func (db *ThreatDB) addPermanent(ip, reason string) (bool, error) {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	db.mu.Lock()
	_, exists := db.badIPs[ip]
	_, wasTemp := db.badIPExpiry[ip]
	_, wasFeed := db.feedSourceLocked(ip)
	db.badIPs[ip] = reason
	db.forgetTempLocked(ip)
	db.mu.Unlock()

	if sdb := store.Global(); sdb != nil {
		err := sdb.AddPermanentBlock(ip, reason)
		return err == nil, err
	}

	// Only append to the flat-file fallback if this is a new local IP. A temp
	// entry or feed-owned entry upgrading to operator evidence must still
	// append, or the operator block would disappear after restart.
	if exists && !wasTemp && !wasFeed {
		return false, nil
	}

	// Fallback: flat-file permanent.txt.
	f, err := os.OpenFile(filepath.Join(db.dbPath, "permanent.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	_, err = fmt.Fprintf(f, "%s # %s [%s]\n", ip, reason, time.Now().Format("2006-01-02"))
	err = errors.Join(err, f.Close())
	return err == nil, err
}

// AddTemporary records an auto-blocked IP for the lifetime of its firewall
// block. Unlike AddPermanent the entry lapses with the block: a permanent
// record turned every temporary auto-block into a forever "known malicious
// IP" that re-flagged (and re-blocked) the address on each later access.
// ttl <= 0 is ignored because auto-block evidence must never become a
// never-expiring threat row. The return value is the deadline written to
// memory, or zero when existing evidence was kept.
func (db *ThreatDB) AddTemporary(ip, reason string, ttl time.Duration) time.Time {
	return db.addExpiring(ip, reason, ttl, false, func(expiresAt time.Time) {
		if sdb := store.Global(); sdb != nil {
			_ = sdb.AddTempBlock(ip, reason, expiresAt)
		}
	})
}

// AddTemporaryUntil records one applied block through the batch consumer.
func (db *ThreatDB) AddTemporaryUntil(ip, reason string, expiresAt time.Time) error {
	return db.AddTemporaryBatch([]store.PermanentBlockEntry{{IP: ip, Reason: reason, ExpiresAt: expiresAt}})
}

// persistAppliedThreats lets tests hold a durable write before publication.
var persistAppliedThreats = (*store.DB).AddAppliedTempBlocks

// AddTemporaryBatch publishes memory only after the batch's durable write.
// The outbox retries on error, including after a process restart.
func (db *ThreatDB) AddTemporaryBatch(entries []store.PermanentBlockEntry) error {
	return db.AddTemporaryBatchFrom(func() []store.PermanentBlockEntry { return entries })
}

// AddTemporaryBatchFrom is AddTemporaryBatch over the entries choose returns
// under the writer lock. A caller that chooses from the firewall state reads
// it there: a removal after that read waits for the commit and then removes
// what the batch wrote.
func (db *ThreatDB) AddTemporaryBatchFrom(choose func() []store.PermanentBlockEntry) error {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	entries := choose()
	if sdb := store.Global(); sdb != nil {
		if err := persistAppliedThreats(sdb, entries); err != nil {
			return err
		}
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, entry := range entries {
		ip, reason, expiresAt := entry.IP, entry.Reason, entry.ExpiresAt
		if !time.Now().Before(expiresAt) {
			continue
		}
		if source, exists := db.badIPs[ip]; exists {
			cur, isTemp := db.badIPExpiry[ip]
			// Keep local permanent evidence, but retain the applied row
			// independently of feeds that may withdraw this address.
			if (!isTemp && !isFeedSourceName(source)) || cur.After(expiresAt) {
				continue
			}
			// Reloaded evidence uses this source label. Replaying its
			// outcome must not change the in-memory view either.
			if cur.Equal(expiresAt) && (source == reason || source == "permanent-blocklist") {
				continue
			}
		}
		db.badIPs[ip] = reason
		db.badIPExpiry[ip] = expiresAt
		delete(db.operatorTemp, ip)
	}
	return nil
}

// AddOperatorTemporary records a timed operator block (the Web UI 24h block)
// for the lifetime of its firewall block. The evidence is operator-sourced
// but lapses with the block, so a mistaken 24h block of a customer address
// does not leave it permanently malicious.
func (db *ThreatDB) AddOperatorTemporary(ip, reason string, ttl time.Duration) {
	if ttl > 0 {
		_, _ = db.RecordOperatorBlock(ip, reason, ttl)
	}
}

// RecordOperatorBlock reports whether the block added evidence. A stronger
// existing record stays in place. A failed write leaves the live evidence
// in memory but must not be reported as a successful save.
func (db *ThreatDB) RecordOperatorBlock(ip, reason string, ttl time.Duration) (bool, error) {
	if ttl == 0 {
		return db.addPermanent(ip, reason)
	}
	var err error
	expiry := db.addExpiring(ip, reason, ttl, true, func(expiresAt time.Time) {
		if sdb := store.Global(); sdb != nil {
			err = sdb.AddOperatorTempBlock(ip, reason, expiresAt)
		}
	})
	return !expiry.IsZero() && err == nil, err
}

func (db *ThreatDB) addExpiring(ip, reason string, ttl time.Duration, operator bool, persist func(time.Time)) time.Time {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	if ttl <= 0 {
		return time.Time{}
	}
	expiresAt := time.Now().Add(ttl)

	db.mu.Lock()
	if source, exists := db.badIPs[ip]; exists {
		cur, isTemp := db.badIPExpiry[ip]
		if !isTemp && (!operator || !isFeedSourceName(source)) {
			// Keep permanent local evidence. Operator decisions must also
			// survive feed withdrawal; feedIPs retains independent coverage.
			db.mu.Unlock()
			return time.Time{}
		}
		if time.Now().Before(cur) && cur.After(expiresAt) {
			// Keep the longer live window; re-blocks extend, never truncate.
			db.mu.Unlock()
			return time.Time{}
		}
	}
	db.badIPs[ip] = reason
	db.badIPExpiry[ip] = expiresAt
	db.markOperatorTempLocked(ip, operator)
	db.mu.Unlock()

	persist(expiresAt)
	// Flat-file fallback (pre-migration) deliberately does not persist:
	// permanent.txt has no expiry column, so a line there would recreate
	// the forever-row this method exists to avoid. The firewall keeps the
	// block itself across restarts.
	return expiresAt
}

func (db *ThreatDB) markOperatorTempLocked(ip string, operator bool) {
	if operator {
		if db.operatorTemp == nil {
			db.operatorTemp = make(map[string]bool)
		}
		db.operatorTemp[ip] = true
	} else {
		delete(db.operatorTemp, ip)
	}
}

func (db *ThreatDB) forgetTempLocked(ip string) {
	delete(db.badIPExpiry, ip)
	delete(db.operatorTemp, ip)
}

// RemoveTemporary removes evidence that only lives as long as a firewall
// block: auto-block rows and timed operator blocks. It leaves permanent
// evidence untouched and restores feed ownership when the IP is
// independently present in a threat feed.
func (db *ThreatDB) RemoveTemporary(ip string) {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	db.removeTemporary(ip)
}

func (db *ThreatDB) removeTemporary(ip string) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.removeTemporaryLocked(ip)
}

func (db *ThreatDB) removeTemporaryLocked(ip string) {
	if _, isTemp := db.badIPExpiry[ip]; isTemp {
		db.forgetTempLocked(ip)
		if feed, ok := db.feedSourceLocked(ip); ok {
			db.badIPs[ip] = feed
		} else {
			delete(db.badIPs, ip)
		}
	}
}

// RemoveStoredTemporaryBlock removes ip's auto-block store row under the
// threat writer lock. An unblock removes the firewall row first, so an
// applied batch that read the row as standing commits before this removal
// and cannot write the threat row back after it.
func RemoveStoredTemporaryBlock(sdb *store.DB, ip string) error {
	if tdb := GetThreatDB(); tdb != nil {
		tdb.writeMu.Lock()
		defer tdb.writeMu.Unlock()
	}
	_, err := sdb.RemoveTemporaryBlock(ip)
	return err
}

// DropAutoBlockThreatRow removes the auto-block threat row for ip after an
// operator unblock. Operator permanent blocks are left in place: a
// firewall-only unblock must not silently clear a deliberate block. A stale
// auto-block row that outlived the firewall block would let ip_reputation
// re-flag the IP into a new block loop, so both the persisted row and the
// in-memory temporary copy go.
func DropAutoBlockThreatRow(ip string) { _ = RemoveAutoBlockThreatRow(ip, nil) }

// RemoveAutoBlockThreatRow is DropAutoBlockThreatRow for a caller that
// reports a stored row it could not remove. A blocker with a live state
// view can distinguish a new block that already replaced the released one.
func RemoveAutoBlockThreatRow(ip string, blocker IPBlocker) error {
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	// Order the check and both removals with applied batches. A batch
	// delivering a later block either finished first or writes after us.
	tdb := GetThreatDB()
	if tdb != nil {
		tdb.writeMu.Lock()
		defer tdb.writeMu.Unlock()
	}
	blockedAgain := blocker != nil && blocker.IsBlocked(ip)
	var err error
	if sdb := store.Global(); sdb != nil {
		if blockedAgain {
			// The release still superseded any earlier operator undo.
			return sdb.InvalidateUndoTargets([]string{ip})
		}
		_, err = sdb.RemoveTemporaryBlock(ip)
	}
	if tdb != nil && !blockedAgain {
		tdb.removeTemporary(ip)
	}
	return err
}

// RemovePermanent removes an IP from the permanent blocklist and in-memory DB.
func (db *ThreatDB) RemovePermanent(ip string) {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	db.mu.Lock()
	db.forgetTempLocked(ip)
	if feed, ok := db.feedSourceLocked(ip); ok {
		db.badIPs[ip] = feed
	} else {
		delete(db.badIPs, ip)
	}
	db.mu.Unlock()

	if sdb := store.Global(); sdb != nil {
		_ = sdb.RemovePermanentBlock(ip)
		return
	}

	// Fallback: rewrite permanent.txt without this IP.
	path := filepath.Join(db.dbPath, "permanent.txt")
	data, err := osFS.ReadFile(path)
	if err != nil {
		return
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			kept = append(kept, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && fields[0] == ip {
			continue // skip this IP
		}
		kept = append(kept, line)
	}
	tmpPath := path + ".tmp"
	_ = os.WriteFile(tmpPath, []byte(strings.Join(kept, "\n")+"\n"), 0600)
	_ = os.Rename(tmpPath, path)
}

// whitelistEntry tracks an IP with optional expiry.
type whitelistEntry struct {
	ExpiresAt time.Time // zero = permanent
}

// AddWhitelist adds an IP to the permanent whitelist.
func (db *ThreatDB) AddWhitelist(ip string) {
	db.addWhitelistEntry(ip, time.Time{})
}

// TempWhitelist adds an IP to the whitelist with a TTL.
func (db *ThreatDB) TempWhitelist(ip string, ttl time.Duration) {
	db.addWhitelistEntry(ip, time.Now().Add(ttl))
}

// ApplyThreatChange orders the comparison, durable replacement and local
// publication with other threat writers. The firewall runs outside this lock.
func (db *ThreatDB) ApplyThreatChange(sdb *store.DB, ip string, change store.ThreatChange) error {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	if err := sdb.ApplyThreatChange(ip, change); err != nil {
		return err
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if w := change.Whitelist; w != nil {
		if w.After != nil {
			db.setWhitelistLocked(ip, *w.After)
		} else {
			delete(db.whitelist, ip)
			delete(db.whitelistMeta, ip)
		}
	}
	delete(db.badIPs, ip)
	db.forgetTempLocked(ip)
	if entry := change.Block; entry != nil {
		db.badIPs[ip] = entry.Reason
		if !entry.ExpiresAt.IsZero() {
			db.badIPExpiry[ip] = entry.ExpiresAt
			db.markOperatorTempLocked(ip, entry.Source == store.ThreatSourceOperator)
		}
	} else if !db.whitelist[ip] {
		db.restoreFeedLocked(ip)
	}
	return nil
}

func (db *ThreatDB) setWhitelistLocked(ip string, expiresAt time.Time) {
	db.whitelist[ip] = true
	if db.whitelistMeta == nil {
		db.whitelistMeta = make(map[string]*whitelistEntry)
	}
	db.whitelistMeta[ip] = &whitelistEntry{ExpiresAt: expiresAt}
}

func (db *ThreatDB) addWhitelistEntry(ip string, expiresAt time.Time) {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	db.mu.Lock()
	db.setWhitelistLocked(ip, expiresAt)
	delete(db.badIPs, ip)
	db.forgetTempLocked(ip)
	db.mu.Unlock()

	if sdb := store.Global(); sdb != nil {
		permanent := expiresAt.IsZero()
		_ = sdb.AddWhitelistEntry(ip, expiresAt, permanent)
		return
	}

	db.saveWhitelistFile()
}

// RemoveWhitelist removes an operator-managed whitelist entry. Config-managed
// entries are replaced only by SetConfigWhitelist.
func (db *ThreatDB) RemoveWhitelist(ip string) {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	db.mu.Lock()
	delete(db.whitelist, ip)
	delete(db.whitelistMeta, ip)
	db.restoreFeedLocked(ip)
	db.mu.Unlock()

	if sdb := store.Global(); sdb != nil {
		_ = sdb.RemoveWhitelistEntry(ip)
		return
	}

	db.saveWhitelistFile()
}

// PruneExpiredWhitelist removes expired temporary whitelist entries.
// Called periodically from the daemon heartbeat.
func (db *ThreatDB) PruneExpiredWhitelist() int {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	now := time.Now()
	pruned := 0
	db.mu.Lock()
	for ip, entry := range db.whitelistMeta {
		if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
			delete(db.whitelist, ip)
			delete(db.whitelistMeta, ip)
			db.restoreFeedLocked(ip)
			pruned++
		}
	}
	db.mu.Unlock()

	if pruned > 0 {
		if sdb := store.Global(); sdb != nil {
			sdb.PruneExpiredWhitelist()
		} else {
			db.saveWhitelistFile()
		}
		fmt.Fprintf(os.Stderr, "[%s] Pruned %d expired whitelist entries\n",
			time.Now().Format("2006-01-02 15:04:05"), pruned)
	}
	return pruned
}

// PruneExpiredThreats removes threat entries whose temp lifetime has
// lapsed, in memory and in the persistent store (which also drops legacy
// no-source auto-block rows written before expiry tagging existed).
// Called periodically from the daemon heartbeat; this is by-design
// lifecycle cleanup, not data retention, so it does not sit behind the
// opt-in retention sweeps.
func (db *ThreatDB) PruneExpiredThreats() int {
	db.writeMu.Lock()
	defer db.writeMu.Unlock()
	now := time.Now()
	pruned := 0
	db.mu.Lock()
	for ip, exp := range db.badIPExpiry {
		if now.Before(exp) {
			continue
		}
		db.forgetTempLocked(ip)
		// A feed may list the IP independently; hand the entry back to
		// the feed instead of dropping it until the next feed rebuild.
		if feed, ok := db.feedSourceLocked(ip); ok {
			db.badIPs[ip] = feed
		} else {
			delete(db.badIPs, ip)
		}
		pruned++
	}
	db.mu.Unlock()

	removed := pruned
	if sdb := store.Global(); sdb != nil {
		// The store count is authoritative: it also covers rows never
		// loaded into memory (expired rows skipped at startup and legacy
		// auto-block rows).
		removed = sdb.PruneExpiredThreats()
	}
	if removed > 0 {
		fmt.Fprintf(os.Stderr, "[%s] Pruned %d expired threat entries\n",
			time.Now().Format("2006-01-02 15:04:05"), removed)
	}
	return removed
}

// isFeedSourceName reports whether a match source names a threat feed
// rather than local evidence.
func isFeedSourceName(source string) bool {
	if source == "threat-feed-cidr" {
		return true
	}
	for _, feed := range threatFeeds {
		if feed.name == source {
			return true
		}
	}
	return false
}

// SetThreatFeedForTest replaces one feed's addresses and networks in the
// global threat DB. For tests only, like SetGlobalThreatDBForTest.
func SetThreatFeedForTest(name string, ips, nets []string) {
	db := globalThreatDB
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.feedIPs == nil {
		db.feedIPs = make(map[string]map[string]struct{})
	}
	if db.feedNets == nil {
		db.feedNets = make(map[string][]*net.IPNet)
	}
	db.feedIPs[name] = make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		db.feedIPs[name][ip] = struct{}{}
	}
	db.feedNets[name] = nil
	for _, raw := range nets {
		if _, n, err := net.ParseCIDR(raw); err == nil {
			db.feedNets[name] = append(db.feedNets[name], n)
		}
	}
}

// IsWhitelisted reports whether ip is on the operator, temporary or config
// whitelist. Expired temporary entries no longer count, as in MapSources.
func (db *ThreatDB) IsWhitelisted(ip string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.isWhitelistedLocked(ip)
}

// WhitelistStatus checks a canonical report address against the live lists.
// Older persisted entries can use a different spelling. Keep their original
// keys for removal and expiry, but treat those aliases as the same address.
func (db *ThreatDB) WhitelistStatus(ip string) (listed, known bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	known = !db.whitelistReadFailed
	if db.isWhitelistedLocked(ip) {
		return true, known
	}
	addr := net.ParseIP(ip)
	for raw := range db.whitelist {
		if strings.Contains(raw, ":") && addr.Equal(net.ParseIP(raw)) && db.isWhitelistedLocked(raw) {
			return true, known
		}
	}
	return false, known
}

func (db *ThreatDB) isWhitelistedLocked(ip string) bool {
	if db.configWhitelist[ip] {
		return true
	}
	if !db.whitelist[ip] {
		return false
	}
	entry := db.whitelistMeta[ip]
	return entry == nil || entry.ExpiresAt.IsZero() || time.Now().Before(entry.ExpiresAt)
}

// ThreatMapSources is what the CSM IP map takes from the threat DB:
// CSM's permanent block history, each feed's addresses and
// networks by feed name, and every currently whitelisted address. All sorted copies.
type ThreatMapSources struct {
	Permanent []string
	FeedIPs   map[string][]string
	FeedNets  map[string][]string
	Whitelist []string
}

// MapSources copies the entries the CSM IP map is built from.
func (db *ThreatDB) MapSources() ThreatMapSources {
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := ThreatMapSources{FeedIPs: map[string][]string{}, FeedNets: map[string][]string{}}
	for ip, source := range db.badIPs {
		if _, temporary := db.badIPExpiry[ip]; !temporary && !isFeedSourceName(source) {
			out.Permanent = append(out.Permanent, ip)
		}
	}
	for name, ips := range db.feedIPs {
		for ip := range ips {
			out.FeedIPs[name] = append(out.FeedIPs[name], ip)
		}
		slices.Sort(out.FeedIPs[name])
	}
	for name, nets := range db.feedNets {
		for _, n := range nets {
			out.FeedNets[name] = append(out.FeedNets[name], n.String())
		}
		slices.Sort(out.FeedNets[name])
	}
	// A snapshot may outlive the next cleanup, so expired temporary entries
	// must not become exceptions in a newly built map.
	now := time.Now()
	for ip := range db.whitelist {
		entry := db.whitelistMeta[ip]
		if entry != nil && !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			continue
		}
		if !db.configWhitelist[ip] {
			out.Whitelist = append(out.Whitelist, ip)
		}
	}
	for ip := range db.configWhitelist {
		out.Whitelist = append(out.Whitelist, ip)
	}
	slices.Sort(out.Permanent)
	slices.Sort(out.Whitelist)
	return out
}

// feedSourceLocked reports which feed lists ip, if any. Caller holds db.mu.
func (db *ThreatDB) feedSourceLocked(ip string) (string, bool) {
	for _, feed := range threatFeeds {
		if _, ok := db.feedIPs[feed.name][ip]; ok {
			return feed.name, true
		}
	}
	return "", false
}

// restoreFeedLocked hands ip back to the feed that lists it once its whitelist
// entry ends. Evidence recorded meanwhile stays. Caller holds db.mu.
func (db *ThreatDB) restoreFeedLocked(ip string) {
	if _, exists := db.badIPs[ip]; exists {
		return
	}
	if feed, ok := db.feedSourceLocked(ip); ok {
		db.badIPs[ip] = feed
	}
}

// WhitelistInfo returns all whitelisted IPs with their expiry info.
type WhitelistIP struct {
	IP         string     `json:"ip"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"` // nil = permanent
	Permanent  bool       `json:"permanent"`
	Configured bool       `json:"configured,omitempty"`
}

func (db *ThreatDB) WhitelistedIPs() []WhitelistIP {
	db.mu.RLock()
	defer db.mu.RUnlock()

	var ips []string
	for ip := range db.whitelist {
		ips = append(ips, ip)
	}
	for ip := range db.configWhitelist {
		if !db.whitelist[ip] {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)

	result := make([]WhitelistIP, len(ips))
	for i, ip := range ips {
		w := WhitelistIP{IP: ip, Configured: db.configWhitelist[ip]}
		if db.whitelist[ip] {
			entry := db.whitelistMeta[ip]
			w.Permanent = entry == nil || entry.ExpiresAt.IsZero()
			if entry != nil && !entry.ExpiresAt.IsZero() {
				t := entry.ExpiresAt
				w.ExpiresAt = &t
			}
		}
		result[i] = w
	}
	return result
}

func (db *ThreatDB) saveWhitelistFile() {
	path := filepath.Join(db.dbPath, "whitelist.txt")
	db.mu.RLock()
	var lines []string
	for ip := range db.whitelist {
		entry := db.whitelistMeta[ip]
		if entry != nil && !entry.ExpiresAt.IsZero() {
			lines = append(lines, fmt.Sprintf("%s expires=%s", ip, entry.ExpiresAt.Format(time.RFC3339)))
		} else {
			lines = append(lines, fmt.Sprintf("%s permanent", ip))
		}
	}
	db.mu.RUnlock()

	sort.Strings(lines)
	tmpPath := path + ".tmp"
	_ = os.WriteFile(tmpPath, []byte(strings.Join(lines, "\n")+"\n"), 0600)
	_ = os.Rename(tmpPath, path)
}

// loadPersistedWhitelist loads IPs from the bbolt store (if available)
// or from the flat-file whitelist.txt.
func (db *ThreatDB) loadPersistedWhitelist() {
	if db.whitelistMeta == nil {
		db.whitelistMeta = make(map[string]*whitelistEntry)
	}

	if sdb := store.Global(); sdb != nil {
		entries, err := sdb.ReadWhitelist()
		db.whitelistReadFailed = err != nil
		now := time.Now()
		for _, e := range entries {
			// Skip expired entries
			if !e.Permanent && !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
				continue
			}
			db.whitelist[e.IP] = true
			db.whitelistMeta[e.IP] = &whitelistEntry{ExpiresAt: e.ExpiresAt}
			delete(db.badIPs, e.IP)
		}
		return
	}

	// Fallback: flat-file whitelist.txt.
	path := filepath.Join(db.dbPath, "whitelist.txt")
	f, err := osFS.Open(path)
	if err != nil {
		db.whitelistReadFailed = !os.IsNotExist(err)
		return
	}
	defer func() { _ = f.Close() }()

	now := time.Now()
	needsRewrite := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := fields[0]
		if net.ParseIP(ip) == nil {
			continue
		}

		entry := &whitelistEntry{}
		// Parse "expires=2026-03-28T19:00:00Z" if present
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "expires=") {
				if t, err := time.Parse(time.RFC3339, f[8:]); err == nil {
					entry.ExpiresAt = t
				}
			}
		}

		// Skip expired entries
		if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
			needsRewrite = true
			continue
		}

		db.whitelist[ip] = true
		db.whitelistMeta[ip] = entry
		delete(db.badIPs, ip)
	}

	if scanner.Err() != nil {
		db.whitelistReadFailed = true
		return
	}
	if needsRewrite {
		// Synchronous: the load path runs once at startup, so the cost
		// is negligible, and a fire-and-forget goroutine would race the
		// daemon's shutdown (potentially leaving a `.tmp` file behind or
		// writing a half-serialized whitelist.txt if the process is
		// killed before the rewrite lands).
		db.saveWhitelistFile()
	}
}

// Count returns the total number of entries in the database.
func (db *ThreatDB) Count() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return len(db.badIPs) + len(db.badNets)
}

// Stats returns statistics for the WebUI dashboard.
func (db *ThreatDB) Stats() map[string]interface{} {
	db.mu.RLock()
	defer db.mu.RUnlock()
	stats := map[string]interface{}{
		"permanent_ips": db.PermanentCount,
		"feed_ips":      db.FeedIPCount,
		"feed_cidrs":    db.FeedNetCount,
		"total":         len(db.badIPs) + len(db.badNets),
		"whitelist":     db.whitelistCountLocked(),
	}
	if !db.LastFeedUpdate.IsZero() {
		stats["last_update"] = db.LastFeedUpdate
	}
	return stats
}

func (db *ThreatDB) whitelistCountLocked() int {
	count := len(db.whitelist)
	for ip := range db.configWhitelist {
		if !db.whitelist[ip] {
			count++
		}
	}
	return count
}

// LastFeedRefresh returns when feeds last loaded successfully, preferring
// the in-memory timestamp over the persisted one. Zero means never.
func (db *ThreatDB) LastFeedRefresh() time.Time {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if !db.LastUpdated.IsZero() {
		return db.LastUpdated
	}
	return db.lastUpdate
}

// StaleFeeds names each feed whose own last download is too old, with its
// time. Another feed that still refreshes says nothing about it.
func (db *ThreatDB) StaleFeeds(now time.Time) []string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var stale []string
	for _, feed := range threatFeeds {
		if at := db.feedUpdated[feed.name]; feedRefreshStale(at, now) {
			stale = append(stale, fmt.Sprintf("%s (%s)", feed.name, at.UTC().Format(time.RFC3339)))
		}
	}
	return stale
}

// FeedsStale returns true if threat feeds have not been updated in over 7 days.
func (db *ThreatDB) FeedsStale() bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	lastRefresh := db.LastUpdated
	if lastRefresh.IsZero() {
		lastRefresh = db.lastUpdate
	}
	return lastRefresh.IsZero() || feedRefreshStale(lastRefresh, time.Now())
}

// UpdateFeeds downloads fresh threat intelligence feeds.
// Downloads outside the lock, then swaps data under lock to avoid blocking
// lookups. Each feed is swapped independently: a feed that fails to download
// (or fails validation) keeps its previously loaded IPs and CIDRs, so a
// transient outage never wipes that feed's coverage. lastUpdate only advances
// when at least one feed succeeded, otherwise the next cycle would skip the
// retry and serve zero feed data for the whole 20h window.
func (db *ThreatDB) UpdateFeeds() error {
	db.mu.RLock()
	lastUpdate := db.lastUpdate
	db.mu.RUnlock()

	// Only update once per day. Strip monotonic readings so suspend time is
	// counted, and retry immediately if the wall clock moved behind the last
	// refresh instead of suppressing downloads until it catches up.
	now := time.Now().Round(0)
	lastUpdate = lastUpdate.Round(0)
	if !lastUpdate.IsZero() && !lastUpdate.After(now) && now.Sub(lastUpdate) < 20*time.Hour {
		return nil
	}

	client := &http.Client{Timeout: 30 * time.Second}

	// Download all feeds OUTSIDE the lock
	type feedResult struct {
		ips  map[string]struct{}
		nets []*net.IPNet
	}
	fresh := make(map[string]feedResult)

	for _, feed := range threatFeeds {
		ips, nets, err := downloadFeed(client, feed.url)
		if err != nil {
			fmt.Fprintf(os.Stderr, "threatdb: error downloading %s: %v\n", feed.name, err)
			continue // keep previous data for this feed
		}

		ipSet := make(map[string]struct{})
		for _, ip := range ips {
			ipSet[ip] = struct{}{}
		}
		// Count the distinct records the cache will hold. Mapped addresses
		// and host bits can otherwise inflate the count.
		seen := make(map[string]struct{})
		nets = slices.DeleteFunc(nets, func(n *net.IPNet) bool {
			key := n.String()
			_, duplicate := seen[key]
			seen[key] = struct{}{}
			return duplicate
		})
		// Validate feed - reject partial downloads to avoid losing good data
		minExpected := feedMinEntries[feed.name]
		if minExpected > 0 && len(ipSet)+len(nets) < minExpected {
			fmt.Fprintf(os.Stderr, "threatdb: WARNING %s returned only %d entries (expected at least %d), keeping cached version\n",
				feed.name, len(ipSet)+len(nets), minExpected)
			continue // keep previous cached data for this feed
		}

		fresh[feed.name] = feedResult{ips: ipSet, nets: nets}

		// Cache to disk. IPs and CIDRs share one file: CIDR lines are
		// distinguishable by "/", so the nets survive a daemon restart
		// and legacy IP-only cache files keep loading unchanged.
		lines := make([]string, 0, len(ipSet)+len(nets))
		for ip := range ipSet {
			lines = append(lines, ip)
		}
		for _, n := range nets {
			lines = append(lines, n.String())
		}
		saveLines(filepath.Join(db.dbPath, feed.name+".txt"), lines)
	}

	if len(fresh) == 0 {
		// Leave lastUpdate untouched so the next cycle retries instead of
		// sitting on stale (or empty) data until the skip window expires.
		return fmt.Errorf("threatdb: all %d feeds failed, keeping previous data", len(threatFeeds))
	}

	feedNames := make(map[string]bool, len(threatFeeds))
	for _, feed := range threatFeeds {
		feedNames[feed.name] = true
	}

	// Swap data UNDER the lock - fast operation
	db.mu.Lock()
	if db.feedIPs == nil {
		db.feedIPs = make(map[string]map[string]struct{})
		for ip, source := range db.badIPs {
			if feedNames[source] {
				if db.feedIPs[source] == nil {
					db.feedIPs[source] = make(map[string]struct{})
				}
				db.feedIPs[source][ip] = struct{}{}
			}
		}
	}
	if db.feedNets == nil {
		db.feedNets = make(map[string][]*net.IPNet)
	}
	for name, result := range fresh {
		// Replace only this feed's previous entries; failed feeds keep
		// their per-feed ownership and are merged back into badIPs below.
		db.feedIPs[name] = result.ips
		db.feedNets[name] = result.nets
	}
	totalIPs, totalNets := db.rebuildFeedLookup(feedNames)
	now = time.Now()
	if db.feedUpdated == nil {
		db.feedUpdated = make(map[string]time.Time)
	}
	for name := range fresh {
		db.feedUpdated[name] = now
	}
	db.lastUpdate = now
	db.FeedIPCount = totalIPs
	db.FeedNetCount = totalNets
	db.LastFeedUpdate = now
	db.LastUpdated = now
	db.mu.Unlock()

	// Save timestamp
	_ = os.WriteFile(filepath.Join(db.dbPath, "last_update"),
		[]byte(now.Format(time.RFC3339)), 0600)

	fmt.Fprintf(os.Stderr, "threatdb: updated %d IPs + %d CIDR ranges (%d/%d feeds succeeded)\n",
		totalIPs, totalNets, len(fresh), len(threatFeeds))

	return nil
}

// loadPermanentBlocklist loads the permanent blocklist from bbolt store
// (if available) or from the flat-file permanent.txt.
func (db *ThreatDB) loadPermanentBlocklist() {
	if sdb := store.Global(); sdb != nil {
		blocks := sdb.AllPermanentBlocks()
		now := time.Now()
		live := 0
		for _, b := range blocks {
			// Expired rows stay out of memory, including legacy no-source
			// auto-block rows (store classifies them in Expired): loading
			// them would resume the permablock loop on upgraded hosts. The
			// periodic prune deletes them from disk.
			if b.Expired(now) {
				continue
			}
			db.badIPs[b.IP] = "permanent-blocklist"
			if !b.ExpiresAt.IsZero() {
				db.badIPExpiry[b.IP] = b.ExpiresAt
				db.markOperatorTempLocked(b.IP, b.Source == store.ThreatSourceOperator)
			}
			live++
		}
		db.PermanentCount = live
		return
	}

	// Fallback: flat-file permanent.txt.
	path := filepath.Join(db.dbPath, "permanent.txt")
	f, err := osFS.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip := strings.Fields(line)[0]
		// Support both IPv4 and IPv6
		if net.ParseIP(ip) != nil && !seen[ip] {
			db.badIPs[ip] = "permanent-blocklist"
			seen[ip] = true
		}
	}
	db.PermanentCount = len(seen)

	// Compact the file if it has duplicates (rewrite with unique entries)
	if db.PermanentCount > 0 {
		compactPermanentFile(path, seen)
	}
}

// compactPermanentFile rewrites the permanent blocklist with unique entries only.
func compactPermanentFile(path string, uniqueIPs map[string]bool) {
	// Read all lines to preserve comments/reasons
	data, err := osFS.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) <= len(uniqueIPs)+5 {
		return // not worth compacting - minimal duplicates
	}

	// Rewrite with deduplication
	seen := make(map[string]bool)
	var unique []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			unique = append(unique, line)
			continue
		}
		ip := strings.Fields(trimmed)[0]
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, line)
		}
	}

	tmpPath := path + ".tmp"
	_ = os.WriteFile(tmpPath, []byte(strings.Join(unique, "\n")+"\n"), 0600)
	_ = os.Rename(tmpPath, path)
}

// loadFeedCache loads cached feed data from disk.
func (db *ThreatDB) loadFeedCache() {
	data, err := osFS.ReadFile(filepath.Join(db.dbPath, "last_update"))
	if err == nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data))); err == nil {
			db.lastUpdate = t
			db.LastFeedUpdate = t
			db.LastUpdated = t
		}
	}

	if db.feedNets == nil {
		db.feedNets = make(map[string][]*net.IPNet)
	}
	if db.feedIPs == nil {
		db.feedIPs = make(map[string]map[string]struct{})
	}
	db.feedUpdated = make(map[string]time.Time, len(threatFeeds))
	feedNames := make(map[string]bool, len(threatFeeds))
	incomplete := false
	for _, feed := range threatFeeds {
		feedNames[feed.name] = true
		db.feedIPs[feed.name] = make(map[string]struct{})
		db.feedNets[feed.name] = nil

		cachePath := filepath.Join(db.dbPath, feed.name+".txt")
		info, statErr := osFS.Stat(cachePath)
		cacheExists := statErr == nil
		if cacheExists {
			// Only a successful download writes the cache file.
			db.feedUpdated[feed.name] = info.ModTime()
		}
		for _, line := range loadLines(cachePath) {
			// Cache files mix plain IPs and CIDR lines ("/" marks a
			// CIDR); legacy IP-only files parse the same way.
			if strings.Contains(line, "/") {
				if _, cidr, err := net.ParseCIDR(line); err == nil {
					db.feedNets[feed.name] = append(db.feedNets[feed.name], cidr)
				}
				continue
			}
			db.feedIPs[feed.name][line] = struct{}{}
		}
		// The download path refuses a feed below its floor; a cache below it
		// is a truncated write, not a smaller feed. Serve nothing from it and
		// drop the update marker so the next cycle downloads instead of
		// honouring the 20-hour skip. A feed with no cache at all (never
		// fetched, or every download refused) is not truncated and must not
		// force a refresh of the others.
		if minExpected := feedMinEntries[feed.name]; cacheExists && minExpected > 0 {
			if n := len(db.feedIPs[feed.name]) + len(db.feedNets[feed.name]); n < minExpected {
				if n > 0 {
					fmt.Fprintf(os.Stderr, "threatdb: WARNING cached %s holds only %d entries (expected >%d); ignoring it until refreshed\n", feed.name, n, minExpected)
				}
				db.feedIPs[feed.name] = make(map[string]struct{})
				db.feedNets[feed.name] = nil
				incomplete = true
			}
		}
	}
	if incomplete {
		db.lastUpdate = time.Time{}
	}
	db.FeedIPCount, db.FeedNetCount = db.rebuildFeedLookup(feedNames)

	// Warn on startup if feeds are stale
	if db.LastUpdated.IsZero() && db.FeedIPCount == 0 && db.FeedNetCount == 0 {
		fmt.Fprintf(os.Stderr, "threatdb: WARNING no threat feed data loaded, feeds have never been fetched\n")
	} else if !db.LastUpdated.IsZero() && time.Since(db.LastUpdated) > 7*24*time.Hour {
		fmt.Fprintf(os.Stderr, "threatdb: WARNING threat feeds are stale (last updated %s, %d days ago)\n",
			db.LastUpdated.Format("2006-01-02"), int(time.Since(db.LastUpdated).Hours()/24))
	}
}

// rebuildFeedLookup rebuilds the flat lookup maps from per-feed data. The
// caller must hold db.mu, or be in the startup load path before publication.
func (db *ThreatDB) rebuildFeedLookup(feedNames map[string]bool) (int, int) {
	preserved := make(map[string]string, len(db.badIPs))
	for ip, source := range db.badIPs {
		if feedNames[source] {
			continue
		}
		preserved[ip] = source
	}
	db.badIPs = preserved

	totalIPs := 0
	for _, feed := range threatFeeds {
		for ip := range db.feedIPs[feed.name] {
			totalIPs++
			if _, exists := db.badIPs[ip]; !exists {
				db.badIPs[ip] = feed.name
			}
		}
	}

	var nets []*net.IPNet
	for _, feed := range threatFeeds {
		nets = append(nets, db.feedNets[feed.name]...)
	}
	db.badNets = nets
	return totalIPs, len(nets)
}

func downloadFeed(client *http.Client, url string) ([]string, []*net.IPNet, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := remotedata.Do(client, req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	addrs, ranges, err := remotedata.ThreatFeed(context.Background(), resp.Body)
	if err != nil {
		return nil, nil, err
	}
	ips := make([]string, len(addrs))
	for i, addr := range addrs {
		ips[i] = addr.Unmap().String()
	}
	nets := make([]*net.IPNet, len(ranges))
	for i, r := range ranges {
		nets[i] = netutil.IPNet(r)
	}
	return ips, nets, nil
}

func saveLines(path string, lines []string) {
	sort.Strings(lines) // sorted for diffing
	// Written whole and renamed into place: an in-place truncate left a
	// crash mid-write serving a partial feed for the next 20 hours.
	data := strings.Join(lines, "\n")
	if len(lines) > 0 {
		data += "\n"
	}
	if err := atomicio.AtomicWrite(path, 0o600, []byte(data)); err != nil {
		fmt.Fprintf(os.Stderr, "threatdb: error saving %s: %v\n", path, err)
	}
}

func loadLines(path string) []string {
	f, err := osFS.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

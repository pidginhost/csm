package threat

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// IPIntelligence is the complete picture of an IP from all sources.
type IPIntelligence struct {
	IP string `json:"ip"`

	// Internal attack history
	AttackRecord *attackdb.IPRecord `json:"attack_record,omitempty"`
	LocalScore   int                `json:"local_score"`
	// SpamScore is the record's spam evidence score.
	SpamScore int `json:"spam_score,omitempty"`

	// ThreatDB (feeds + permanent blocklist)
	InThreatDB     bool   `json:"in_threat_db"`
	ThreatDBSource string `json:"threat_db_source,omitempty"`
	// ThreatDBPermanent marks local evidence that never lapses, so an
	// unblocked IP keeps scoring as malicious and is flagged again on its
	// next sighting. ThreatDBExpiresAt is set when the evidence lapses
	// with the block that recorded it.
	ThreatDBPermanent bool       `json:"threat_db_permanent,omitempty"`
	ThreatDBExpiresAt *time.Time `json:"threat_db_expires_at,omitempty"`

	// AbuseIPDB cache
	AbuseScore    int    `json:"abuse_score"`
	AbuseCategory string `json:"abuse_category,omitempty"`

	// A failed read leaves the verdict unknown. Never report a clean IP
	// or fall back to a tracker that cannot prove enforcement.
	BlockStateError  error      `json:"-"`
	CurrentlyBlocked bool       `json:"currently_blocked"`
	BlockReason      string     `json:"block_reason,omitempty"`
	BlockedAt        *time.Time `json:"blocked_at,omitempty"`
	BlockExpiresAt   *time.Time `json:"block_expires_at,omitempty"`
	BlockPermanent   bool       `json:"block_permanent,omitempty"`

	// GeoIP (populated by API layer, not by Lookup)
	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`
	City        string `json:"city,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	ASOrg       string `json:"as_org,omitempty"`
	Network     string `json:"network,omitempty"`

	// Composite
	UnifiedScore int    `json:"unified_score"`
	Verdict      string `json:"verdict"` // "clean", "suspicious", "malicious", "blocked", "unknown"
}

// Lookup returns the full intelligence picture for an IP.
// All reads are local (no network calls). Pre-loads shared state files
// once (same as LookupBatch) to avoid re-reading per field.
func Lookup(ip, statePath string) *IPIntelligence {
	abuseCache := loadFullAbuseCache(statePath)
	blockMap, blockErr := loadFullBlockState(statePath)

	intel := &IPIntelligence{
		BlockStateError: blockErr,
		IP:              ip,
		AbuseScore:      -1, // not cached
	}

	// 1. Attack DB
	if adb := attackdb.Global(); adb != nil {
		if rec := adb.LookupIP(ip); rec != nil {
			intel.AttackRecord = rec
			intel.LocalScore = rec.ThreatScore
			intel.SpamScore = attackdb.SpamScore(rec.Mail, time.Now())
		}
	}

	// 2. ThreatDB (feeds + permanent)
	if tdb := checks.GetThreatDB(); tdb != nil {
		applyThreatDBMatch(intel, tdb)
	}

	// 3. AbuseIPDB from pre-loaded cache
	if entry, ok := abuseCache[ip]; ok {
		intel.AbuseScore = entry.Score
		intel.AbuseCategory = entry.Category
	}

	// 4. Block state from pre-loaded map
	applyBlockState(intel, blockMap)

	computeVerdict(intel)
	return intel
}

// LookupBatch returns intelligence for multiple IPs efficiently.
// Pre-loads shared state files once instead of per-IP.
func LookupBatch(ips []string, statePath string) []*IPIntelligence {
	results := make([]*IPIntelligence, len(ips))
	abuseCache := loadFullAbuseCache(statePath)
	blockMap, blockErr := loadFullBlockState(statePath)

	for i, ip := range ips {
		intel := &IPIntelligence{
			BlockStateError: blockErr,
			IP:              ip,
			AbuseScore:      -1,
		}

		// Attack DB
		if adb := attackdb.Global(); adb != nil {
			if rec := adb.LookupIP(ip); rec != nil {
				intel.AttackRecord = rec
				intel.LocalScore = rec.ThreatScore
				intel.SpamScore = attackdb.SpamScore(rec.Mail, time.Now())
			}
		}

		// ThreatDB
		if tdb := checks.GetThreatDB(); tdb != nil {
			applyThreatDBMatch(intel, tdb)
		}

		// AbuseIPDB from pre-loaded cache
		if entry, ok := abuseCache[ip]; ok {
			intel.AbuseScore = entry.Score
			intel.AbuseCategory = entry.Category
		}

		// Block state from pre-loaded map
		applyBlockState(intel, blockMap)

		computeVerdict(intel)
		results[i] = intel
	}
	return results
}

// applyThreatDBMatch copies the threat-DB match and its lifetime onto intel.
func applyThreatDBMatch(intel *IPIntelligence, tdb *checks.ThreatDB) {
	match, found := tdb.LookupMatch(intel.IP)
	if !found {
		return
	}
	intel.InThreatDB = true
	intel.ThreatDBSource = match.Source
	intel.ThreatDBPermanent = match.Permanent
	if !match.ExpiresAt.IsZero() {
		t := match.ExpiresAt
		intel.ThreatDBExpiresAt = &t
	}
}

func computeVerdict(intel *IPIntelligence) {
	intel.UnifiedScore = intel.LocalScore
	if intel.AbuseScore > intel.UnifiedScore {
		intel.UnifiedScore = intel.AbuseScore
	}
	if intel.InThreatDB && intel.UnifiedScore < 100 {
		intel.UnifiedScore = 100
	}

	switch {
	case intel.BlockStateError != nil:
		intel.Verdict = "unknown"
	case intel.CurrentlyBlocked:
		intel.Verdict = "blocked"
	case intel.UnifiedScore >= 80:
		intel.Verdict = "malicious"
	case intel.UnifiedScore >= 40:
		intel.Verdict = "suspicious"
	default:
		intel.Verdict = "clean"
	}
}

func applyBlockState(intel *IPIntelligence, blockMap map[string]*blockEntry) {
	bs, ok := blockMap[intel.IP]
	if !ok {
		return
	}
	intel.CurrentlyBlocked = true
	intel.BlockReason = bs.reason
	intel.BlockPermanent = bs.permanent
	if !bs.blockedAt.IsZero() {
		t := bs.blockedAt
		intel.BlockedAt = &t
	}
	if !bs.expiresAt.IsZero() && bs.expiresAt.Year() > 1 {
		t := bs.expiresAt
		intel.BlockExpiresAt = &t
	}
}

// --- AbuseIPDB cache reader ---

type abuseEntry struct {
	Score    int    `json:"score"`
	Category string `json:"category"`
}

func loadFullAbuseCache(statePath string) map[string]*abuseEntry {
	result := make(map[string]*abuseEntry)
	sixHoursAgo := time.Now().Add(-6 * time.Hour)

	// Try bbolt store first - after migration the flat file is renamed to .bak.
	if sdb := store.Global(); sdb != nil {
		for ip, entry := range sdb.AllReputation() {
			if entry.CheckedAt.Before(sixHoursAgo) || entry.Score < 0 {
				continue // expired or error sentinel
			}
			result[ip] = &abuseEntry{Score: entry.Score, Category: entry.Category}
		}
		return result
	}

	// Fallback: flat-file JSON (pre-migration).
	type cacheEntry struct {
		Score     int       `json:"score"`
		Category  string    `json:"category"`
		CheckedAt time.Time `json:"checked_at"`
	}
	type cacheFile struct {
		Entries map[string]*cacheEntry `json:"entries"`
	}

	// #nosec G304 -- filepath.Join under operator-configured statePath.
	data, err := os.ReadFile(filepath.Join(statePath, "reputation_cache.json"))
	if err != nil {
		return result
	}
	var cf cacheFile
	if json.Unmarshal(data, &cf) != nil || cf.Entries == nil {
		return result
	}
	for ip, entry := range cf.Entries {
		if entry.CheckedAt.Before(sixHoursAgo) || entry.Score < 0 {
			continue // expired or error sentinel
		}
		result[ip] = &abuseEntry{Score: entry.Score, Category: entry.Category}
	}
	return result
}

// --- Firewall block state reader ---

type blockEntry struct {
	reason    string
	blockedAt time.Time
	expiresAt time.Time
	permanent bool
}

func loadFullBlockState(statePath string) (map[string]*blockEntry, error) {
	result := make(map[string]*blockEntry)
	now := time.Now()

	// Saved rows win even when none is enforced, or none can be read. Legacy
	// bookkeeping cannot prove that a held-back or removed block is enforced.
	rows, err := firewall.LoadRows(statePath)
	if err != nil && !errors.Is(err, firewall.ErrStateUninitialized) {
		return nil, err
	}
	if err == nil {
		for _, entry := range rows.Enforced().Blocked {
			result[entry.IP] = &blockEntry{
				reason:    entry.Reason,
				blockedAt: entry.BlockedAt,
				expiresAt: entry.ExpiresAt,
				permanent: entry.ExpiresAt.IsZero() || entry.ExpiresAt.Year() <= 1,
			}
		}
		return result, nil
	}

	// CSM blocked_ips.json (legacy fallback when engine state is absent)
	type csmEntry struct {
		IP        string    `json:"ip"`
		Reason    string    `json:"reason"`
		BlockedAt time.Time `json:"blocked_at"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	type csmFile struct {
		IPs []csmEntry `json:"ips"`
	}
	// #nosec G304 -- filepath.Join under operator-configured statePath.
	if data, err := os.ReadFile(filepath.Join(statePath, "blocked_ips.json")); err == nil {
		var cf csmFile
		if json.Unmarshal(data, &cf) == nil {
			for _, entry := range cf.IPs {
				if entry.ExpiresAt.IsZero() || now.Before(entry.ExpiresAt) {
					if _, exists := result[entry.IP]; !exists {
						perm := entry.ExpiresAt.IsZero() || entry.ExpiresAt.Year() <= 1
						result[entry.IP] = &blockEntry{
							reason:    entry.Reason,
							blockedAt: entry.BlockedAt,
							expiresAt: entry.ExpiresAt,
							permanent: perm,
						}
					}
				}
			}
		}
	}

	return result, nil
}

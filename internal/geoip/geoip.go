// Package geoip provides IP geolocation via MaxMind GeoLite2 databases
// and on-demand RDAP lookups for detailed ISP/org information.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pidginhost/csm/internal/remotedata"
)

// Info contains geolocation and network information for an IP.
type Info struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`      // ISO 3166-1 alpha-2 (e.g. "US")
	CountryName string `json:"country_name"` // Full name (e.g. "United States")
	City        string `json:"city,omitempty"`
	ASN         uint   `json:"asn,omitempty"`          // Autonomous System Number
	ASOrg       string `json:"as_org,omitempty"`       // AS Organization (ISP)
	Network     string `json:"network,omitempty"`      // CIDR range
	RDAPOrg     string `json:"rdap_org,omitempty"`     // Detailed org from RDAP (on-demand)
	RDAPName    string `json:"rdap_name,omitempty"`    // Network name from RDAP
	RDAPCountry string `json:"rdap_country,omitempty"` // Country from RDAP
}

// DB holds the MaxMind database readers.
type DB struct {
	mu       sync.RWMutex
	cityDB   *maxminddb.Reader
	asnDB    *maxminddb.Reader
	dbDir    string
	editions []string
	rdapMu   sync.Mutex
	rdapTTL  map[string]rdapCacheEntry
}

type rdapCacheEntry struct {
	info    Info
	fetched time.Time
	// failed marks a lookup that did not complete (transport error,
	// non-200, undecodable body). Such an entry is retried after
	// rdapNegativeTTL instead of standing as an empty answer for a day.
	failed bool
}

// rdapBaseURL is the RDAP bootstrap endpoint; var so tests can point it at
// a local server. rdapNegativeTTL bounds how long a failed lookup is kept
// before the address is tried again.
var (
	rdapBaseURL             = "https://rdap.org/ip/"
	rdapNegativeTTL         = 10 * time.Minute
	rdapPositiveTTL         = 24 * time.Hour
	errRDAPLookupIncomplete = errors.New("rdap lookup did not complete")
)

// MaxMind GeoLite2 record structures
type cityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

type asnRecord struct {
	ASN uint   `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

// Editions a lookup can read, the most detailed first. Country databases tell
// the country but not the city.
var (
	placeEditions = []string{"GeoIP2-Enterprise", "GeoIP2-City", "GeoLite2-City", "GeoIP2-Country", "GeoLite2-Country"}
	asnEditions   = []string{"GeoIP2-ISP", "GeoLite2-ASN"}
)

// openFirst opens the first usable database of candidates. A configured
// edition comes first: one that is no longer configured is no longer updated.
func openFirst(dbDir string, candidates, configured []string) (*maxminddb.Reader, string, error) {
	var errs []error
	for _, want := range []bool{true, false} {
		for _, edition := range candidates {
			if slices.Contains(configured, edition) != want {
				continue
			}
			path := filepath.Join(dbDir, edition+".mmdb")
			r, err := maxminddb.Open(path)
			if err == nil {
				return r, path, nil
			}
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
			}
		}
	}
	if len(errs) == 0 {
		return nil, "", fmt.Errorf("none of %s found in %s", strings.Join(candidates, ", "), dbDir)
	}
	return nil, "", errors.Join(errs...)
}

// Open loads MaxMind databases from the given directory: one for the place of
// an address and one for its network. editions are the configured ones.
// Returns nil if no databases found (graceful degradation).
func Open(dbDir string, editions ...string) *DB {
	if dbDir == "" {
		return nil
	}

	db := &DB{
		dbDir:    dbDir,
		editions: editions,
		rdapTTL:  make(map[string]rdapCacheEntry),
	}

	if r, path, err := openFirst(dbDir, placeEditions, editions); err == nil {
		db.cityDB = r
		fmt.Fprintf(os.Stderr, "geoip: loaded %s\n", path)
	}
	if r, path, err := openFirst(dbDir, asnEditions, editions); err == nil {
		db.asnDB = r
		fmt.Fprintf(os.Stderr, "geoip: loaded %s\n", path)
	}

	if db.cityDB == nil && db.asnDB == nil {
		fmt.Fprintf(os.Stderr, "geoip: no databases found in %s (download GeoLite2-City.mmdb and GeoLite2-ASN.mmdb)\n", dbDir)
		return nil
	}

	return db
}

// Close releases database resources.
func (db *DB) Close() {
	if db == nil {
		return
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.cityDB != nil {
		_ = db.cityDB.Close()
	}
	if db.asnDB != nil {
		_ = db.asnDB.Close()
	}
}

// Reload opens new database readers and swaps them in atomically.
// Opens replacement readers first - if both fail, the old readers stay in place.
// If one succeeds and the other fails, only the successful one is swapped.
func (db *DB) Reload() error {
	if db == nil {
		return fmt.Errorf("geoip: cannot reload nil DB")
	}

	// Open replacements before taking lock
	newCity, _, cityErr := openFirst(db.dbDir, placeEditions, db.editions)
	newASN, _, asnErr := openFirst(db.dbDir, asnEditions, db.editions)

	if cityErr != nil && asnErr != nil {
		return fmt.Errorf("geoip: reload failed - city: %v, asn: %v", cityErr, asnErr)
	}

	db.mu.Lock()
	if newCity != nil {
		if db.cityDB != nil {
			_ = db.cityDB.Close()
		}
		db.cityDB = newCity
	}
	if newASN != nil {
		if db.asnDB != nil {
			_ = db.asnDB.Close()
		}
		db.asnDB = newASN
	}
	db.mu.Unlock()

	if cityErr != nil {
		fmt.Fprintf(os.Stderr, "geoip: reload warning - city DB failed: %v\n", cityErr)
	}
	if asnErr != nil {
		fmt.Fprintf(os.Stderr, "geoip: reload warning - ASN DB failed: %v\n", asnErr)
	}

	return nil
}

// OpenFresh creates a new DB from databases on disk.
// Use when no DB existed at startup and databases have since been downloaded.
// Returns nil if no databases found (same behavior as Open).
func OpenFresh(dbDir string, editions ...string) *DB {
	return Open(dbDir, editions...)
}

// Lookup returns geolocation info for an IP from local MaxMind databases.
// Fast (microseconds), no network calls.
func (db *DB) Lookup(ip string) Info {
	info := Info{IP: ip}
	if db == nil {
		return info
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return info
	}

	db.mu.RLock()
	defer db.mu.RUnlock()

	if db.cityDB != nil {
		var record cityRecord
		result := db.cityDB.Lookup(addr)
		if err := result.Decode(&record); err == nil {
			info.Country = record.Country.ISOCode
			info.CountryName = record.Country.Names["en"]
			info.City = record.City.Names["en"]
			if prefix := result.Prefix(); prefix.IsValid() {
				info.Network = prefix.String()
			}
		}
	}

	if db.asnDB != nil {
		var record asnRecord
		result := db.asnDB.Lookup(addr)
		if err := result.Decode(&record); err == nil {
			info.ASN = record.ASN
			info.ASOrg = record.Org
		}
	}

	return info
}

// LookupWithRDAP returns geolocation info plus on-demand RDAP details.
// The RDAP lookup is cached for 24 hours.
func (db *DB) LookupWithRDAP(ip string) Info {
	info := db.Lookup(ip)

	// Check RDAP cache
	db.rdapMu.Lock()
	if cached, ok := db.rdapTTL[ip]; ok {
		ttl := rdapPositiveTTL
		if cached.failed {
			ttl = rdapNegativeTTL
		}
		if time.Since(cached.fetched) < ttl {
			db.rdapMu.Unlock()
			info.RDAPOrg = cached.info.RDAPOrg
			info.RDAPName = cached.info.RDAPName
			info.RDAPCountry = cached.info.RDAPCountry
			return info
		}
	}
	db.rdapMu.Unlock()

	// Fetch from RDAP. A failure is cached only briefly so an outage does
	// not blank the registry data for a day.
	rdapInfo, err := fetchRDAP(ip)
	if errors.Is(err, remotedata.ErrNoReader) {
		return info
	}
	info.RDAPOrg = rdapInfo.RDAPOrg
	info.RDAPName = rdapInfo.RDAPName
	info.RDAPCountry = rdapInfo.RDAPCountry

	// Cache
	db.rdapMu.Lock()
	db.rdapTTL[ip] = rdapCacheEntry{info: rdapInfo, fetched: time.Now(), failed: err != nil}
	db.evictRDAPLocked()
	db.rdapMu.Unlock()

	return info
}

// maxRDAPCacheEntries hard-caps the RDAP cache. Caller holds db.rdapMu.
const maxRDAPCacheEntries = 10000

// evictRDAPLocked bounds the RDAP cache. It first drops expired entries; if the
// map is still over the cap (every entry fresh, e.g. a burst of distinct
// lookups within the 24h TTL), it evicts the oldest entries until at the cap so
// the map cannot grow without bound. Caller holds db.rdapMu.
func (db *DB) evictRDAPLocked() {
	if len(db.rdapTTL) <= maxRDAPCacheEntries {
		return
	}
	for k, v := range db.rdapTTL {
		if time.Since(v.fetched) > 24*time.Hour {
			delete(db.rdapTTL, k)
		}
	}
	for len(db.rdapTTL) > maxRDAPCacheEntries {
		var oldestKey string
		var oldest time.Time
		for k, v := range db.rdapTTL {
			if oldestKey == "" || v.fetched.Before(oldest) {
				oldestKey = k
				oldest = v.fetched
			}
		}
		if oldestKey == "" {
			break
		}
		delete(db.rdapTTL, oldestKey)
	}
}

// RDAP lookup - fetches from the appropriate RIR
func fetchRDAP(ip string) (Info, error) {
	var info Info
	url := rdapBaseURL + ip

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return info, fmt.Errorf("%w: %v", errRDAPLookupIncomplete, err)
	}
	resp, err := remotedata.Do(client, req)
	if err != nil {
		return info, fmt.Errorf("%w: %v", errRDAPLookupIncomplete, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return info, fmt.Errorf("%w: HTTP %d", errRDAPLookupIncomplete, resp.StatusCode)
	}

	rdap, err := remotedata.RDAP(context.Background(), resp.Body)
	if err != nil {
		return info, fmt.Errorf("%w: %w", errRDAPLookupIncomplete, err)
	}
	info.RDAPName = rdap.Name
	info.RDAPCountry = rdap.Country
	info.RDAPOrg = rdap.Org
	return info, nil
}

// Package geoip provides IP geolocation via MaxMind GeoLite2 databases
// and on-demand RDAP lookups for detailed ISP/org information.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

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
	// Unavailable means the databases could not be asked: the empty fields
	// say nothing about the address.
	Unavailable bool `json:"unavailable,omitempty"`
}

// DB answers lookups from the MaxMind databases, which a Reader reads.
type DB struct {
	reader   Reader
	dbDir    string
	editions []string
	lifetime context.Context
	cancel   context.CancelFunc

	mu          sync.Mutex
	cityDB      *os.File
	asnDB       *os.File
	nextVersion int // reloads can finish in a different order than they began
	version     int
	cache       map[netip.Addr]cachedInfo
	// pausedUntil is when lookups ask the reader again after a failure.
	pausedUntil time.Time
	nextWarmUp  time.Time
	failingFrom time.Time // zero while the reader works at its normal pace
	answered    bool
	// slowWait is the time slow answers took since slowFrom, up to slowTo.
	slowWait         time.Duration
	slowFrom, slowTo time.Time

	rdapMu  sync.Mutex
	rdapTTL map[string]rdapCacheEntry
}

type cachedInfo struct {
	info  Info
	until time.Time
}

const (
	// openTimeout bounds opening the databases, the start of a worker
	// included.
	openTimeout = 20 * time.Second
	// lookupWait is the longest a lookup holds up its caller: a log reader
	// or a page.
	lookupWait = 2 * time.Second
	// lookupPause is how long lookups answer unknown after the reader
	// failed, so that a broken one does not cost lookupWait per log line.
	lookupPause = 30 * time.Second
	// recoveryWait is how long a failure passes for an interruption. After
	// it the host is like one without databases.
	recoveryWait = 10 * time.Minute
	// warmUpInterval spaces the starts that may end a pause early.
	warmUpInterval = 5 * time.Minute
	// slowAnswer is what a lookup may take without counting as slow: far more
	// than the reader needs, so that many new addresses alone never add up.
	slowAnswer = 100 * time.Millisecond
	// maxSlowWait is how long slow answers may hold callers up within one
	// lookupPause. A normal start of a worker stays below it.
	maxSlowWait    = 2 * lookupWait
	lookupTTL      = time.Hour
	maxCachedInfos = 20000
)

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

// Editions a lookup can read, the most detailed first. Country databases tell
// the country but not the city.
var (
	placeEditions = []string{"GeoIP2-Enterprise", "GeoIP2-City", "GeoLite2-City", "GeoIP2-Country", "GeoLite2-Country"}
	asnEditions   = []string{"GeoIP2-ISP", "GeoLite2-ASN"}
)

// openFirst opens the first usable database of candidates. A configured
// edition comes first: one that is no longer configured is no longer updated.
// One the reader cannot be asked about yet is used too: an update has checked it.
func (db *DB) openFirst(ctx context.Context, candidates []string) (*os.File, bool, error) {
	var errs []error
	for _, want := range []bool{true, false} {
		for _, edition := range candidates {
			if slices.Contains(db.editions, edition) != want {
				continue
			}
			f, err := openDatabase(filepath.Join(db.dbDir, edition+".mmdb"))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err == nil {
				_, err = db.reader.Lookup(ctx, f, nil, nil)
				if !errors.Is(err, ErrRefused) {
					return f, err == nil, nil
				}
				err = fmt.Errorf("%s: %w", f.Name(), err)
				_ = f.Close()
			}
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil, false, fmt.Errorf("none of %s found in %s", strings.Join(candidates, ", "), db.dbDir)
	}
	return nil, false, errors.Join(errs...)
}

// Open opens the MaxMind databases in the given directory for reader: one for
// the place of an address and one for its network. editions are the configured
// ones. Returns nil without a reader or a database (graceful degradation).
func Open(reader Reader, dbDir string, editions ...string) *DB {
	if reader == nil || dbDir == "" {
		return nil
	}

	db := &DB{
		reader:   reader,
		dbDir:    dbDir,
		editions: editions,
		cache:    make(map[netip.Addr]cachedInfo),
		rdapTTL:  make(map[string]rdapCacheEntry),
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	var cityOK, asnOK bool
	db.cityDB, cityOK, _ = db.openFirst(ctx, placeEditions)
	db.asnDB, asnOK, _ = db.openFirst(ctx, asnEditions)
	db.answered = cityOK || asnOK
	for _, f := range []*os.File{db.cityDB, db.asnDB} {
		if f != nil {
			fmt.Fprintf(os.Stderr, "geoip: loaded %s\n", f.Name())
		}
	}

	if db.cityDB == nil && db.asnDB == nil {
		fmt.Fprintf(os.Stderr, "geoip: no databases found in %s (download GeoLite2-City.mmdb and GeoLite2-ASN.mmdb)\n", dbDir)
		return nil
	}

	db.lifetime, db.cancel = context.WithCancel(context.Background())
	return db
}

// Close stops background work and releases the databases. Lookups already
// using their own descriptors may finish.
func (db *DB) Close() {
	if db == nil {
		return
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.cancel != nil {
		db.cancel()
	}
	_ = db.cityDB.Close() // Closing a nil file is an error, not a panic.
	_ = db.asnDB.Close()
	db.cityDB, db.asnDB = nil, nil
	db.version++
	clear(db.cache)
}

// Reload opens new databases and swaps them in atomically.
// Opens replacements first - if both fail, the old databases stay in place.
// If one succeeds and the other fails, only the successful one is swapped.
func (db *DB) Reload() error {
	if db == nil {
		return fmt.Errorf("geoip: cannot reload nil DB")
	}

	db.mu.Lock()
	if db.cityDB == nil && db.asnDB == nil {
		db.mu.Unlock()
		return os.ErrClosed
	}
	db.nextVersion++
	version := db.nextVersion
	db.mu.Unlock()

	ctx, cancel := context.WithTimeout(db.lifetime, openTimeout)
	defer cancel()
	newCity, cityOK, cityErr := db.openFirst(ctx, placeEditions)
	newASN, asnOK, asnErr := db.openFirst(ctx, asnEditions)

	if cityErr != nil && asnErr != nil {
		return fmt.Errorf("geoip: reload failed - city: %v, asn: %v", cityErr, asnErr)
	}

	db.mu.Lock()
	closed := db.cityDB == nil && db.asnDB == nil
	if closed || version < db.version {
		db.mu.Unlock()
		_, _ = newCity.Close(), newASN.Close()
		if closed {
			return os.ErrClosed
		}
		return nil
	}
	if newCity != nil {
		_ = db.cityDB.Close()
		db.cityDB = newCity
	}
	if newASN != nil {
		_ = db.asnDB.Close()
		db.asnDB = newASN
	}
	db.version = version
	db.answered = db.answered || cityOK || asnOK
	clear(db.cache)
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
func OpenFresh(reader Reader, dbDir string, editions ...string) *DB {
	return Open(reader, dbDir, editions...)
}

// Lookup returns geolocation info for an IP from local MaxMind databases.
// No network calls. It takes at most lookupWait, and then Unavailable is set.
func (db *DB) Lookup(ip string) Info {
	return db.LookupAll([]string{ip})[0]
}

// HasASN distinguishes a reader outage from a host with only a place database.
func (db *DB) HasASN() bool {
	if db == nil {
		return false
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.asnDB != nil
}

// Interrupted reports whether an Unavailable answer is worth waiting for: the
// reader answered before and has not failed for long.
func (db *DB) Interrupted() bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.answered && (db.failingFrom.IsZero() || time.Since(db.failingFrom) < recoveryWait)
}

// LookupAll is Lookup for a list: one Info for each of ips, in their order.
func (db *DB) LookupAll(ips []string) []Info {
	infos := make([]Info, len(ips))
	for i, ip := range ips {
		infos[i].IP = ip
	}
	if db == nil {
		return infos
	}

	var unknown map[netip.Addr][]int
	db.mu.Lock()
	if db.cityDB == nil && db.asnDB == nil {
		db.mu.Unlock()
		return infos
	}
	now := time.Now()
	for i, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		addr = addr.WithZone("")
		if hit, ok := db.cache[addr]; ok && now.Before(hit.until) {
			infos[i] = hit.info
			infos[i].IP = ip
			continue
		}
		if unknown == nil {
			unknown = make(map[netip.Addr][]int)
		}
		unknown[addr] = append(unknown[addr], i)
	}
	if len(unknown) == 0 {
		db.mu.Unlock()
		return infos
	}
	if now.Before(db.pausedUntil) {
		db.mu.Unlock()
	} else {
		// Pin the files in the same generation as the cache hits.
		version := db.version
		files, err := db.dupLocked()
		db.mu.Unlock()
		if err == nil {
			addrs := slices.Collect(maps.Keys(unknown))
			var answers []Info
			answers, err = db.ask(files, addrs, now)
			for j, info := range answers {
				addr := addrs[j]
				for _, i := range unknown[addr] {
					infos[i] = info
					infos[i].IP = ips[i]
				}
				delete(unknown, addr)
			}
			db.cacheAnswers(version, addrs, answers)
		}
		db.finishLookup(version, now, err)
	}
	for _, at := range unknown {
		for _, i := range at {
			infos[i].Unavailable = true
		}
	}
	return infos
}

type lookupFiles struct{ city, asn *os.File }

func (f lookupFiles) close() {
	_, _ = f.city.Close(), f.asn.Close()
}

func (db *DB) dupLocked() (lookupFiles, error) {
	city, cityErr := dupFile(db.cityDB)
	asn, asnErr := dupFile(db.asnDB)
	files := lookupFiles{city, asn}
	if err := errors.Join(cityErr, asnErr); err != nil {
		files.close()
		return lookupFiles{}, err
	}
	return files, nil
}

// ask returns the completed batches even if a later one fails. A canceled
// worker call can still be reaping the process at the deadline. It owns
// the duplicate descriptors until it returns, never the caller's results.
func (db *DB) ask(files lookupFiles, addrs []netip.Addr, began time.Time) ([]Info, error) {
	ctx, cancel := context.WithDeadline(context.Background(), began.Add(lookupWait))
	defer cancel()
	batches := make(chan []Info)
	var readErr error // read only after the channel closes
	go func() {
		defer close(batches)
		defer files.close()
		for batch := range slices.Chunk(addrs, MaxLookupBatch) {
			got, err := db.reader.Lookup(ctx, files.city, files.asn, batch)
			if err != nil {
				readErr = err
				return
			}
			select {
			case batches <- got:
			case <-ctx.Done():
				return
			}
		}
	}()
	answers := make([]Info, 0, len(addrs))
	for {
		select {
		case <-ctx.Done():
			return answers, ctx.Err()
		case batch, ok := <-batches:
			if !ok {
				return answers, errors.Join(readErr, ctx.Err())
			}
			answers = append(answers, batch...)
		}
	}
}

func (db *DB) cacheAnswers(version int, addrs []netip.Addr, answers []Info) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.version != version || len(answers) == 0 {
		return
	}
	db.answered = true
	until := time.Now().Add(lookupTTL)
	for i, info := range answers {
		if len(db.cache) >= maxCachedInfos {
			clear(db.cache)
		}
		db.cache[addrs[i]] = cachedInfo{info: info, until: until}
	}
}

// checkPaceLocked counts slow answers. A reader can hold callers up
// without ever failing.
func (db *DB) checkPaceLocked(began, now time.Time) error {
	if now.Sub(began) < slowAnswer {
		return nil
	}
	if now.Sub(db.slowFrom) > lookupPause {
		db.slowFrom, db.slowWait = began, 0
	}
	// Callers that waited together count once.
	if began.Before(db.slowTo) {
		began = db.slowTo
	}
	db.slowTo = now
	if db.slowWait += now.Sub(began); db.slowWait < maxSlowWait {
		return nil
	}
	db.slowWait = 0
	return errors.New("answers take too long")
}

func (db *DB) finishLookup(version int, began time.Time, err error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if version != db.version {
		return
	}
	now := time.Now()
	if err == nil {
		err = db.checkPaceLocked(began, now)
	}
	if err == nil {
		// Neither a slow answer nor a request made before the pause
		// proves that the reader has recovered.
		if !db.failingFrom.IsZero() && now.Sub(began) < slowAnswer && !began.Before(db.pausedUntil.Add(-lookupPause)) {
			db.failingFrom = time.Time{}
			fmt.Fprintf(os.Stderr, "geoip: lookups work again\n")
		}
		return
	}
	if !now.Before(db.pausedUntil) {
		db.pausedUntil = now.Add(lookupPause)
	}
	if db.failingFrom.IsZero() {
		db.failingFrom = now
		fmt.Fprintf(os.Stderr, "geoip: lookups answer unknown until the reader works again: %q\n", err)
	}
	// A worker can take longer to start than a lookup may wait. Start one
	// without a caller, but not again and again for a database that hangs it.
	if !errors.Is(err, context.DeadlineExceeded) || now.Before(db.nextWarmUp) {
		return
	}
	files, dupErr := db.dupLocked()
	if dupErr != nil {
		return
	}
	db.nextWarmUp = now.Add(warmUpInterval)
	pause := db.pausedUntil
	go func() {
		defer files.close()
		ctx, cancel := context.WithTimeout(db.lifetime, openTimeout)
		defer cancel()
		if _, openErr := db.reader.Lookup(ctx, files.city, files.asn, nil); openErr != nil {
			return
		}
		// Opening the files lets callers try again. Only a real answer
		// can restart the recovery window.
		db.mu.Lock()
		if version == db.version && pause.Equal(db.pausedUntil) {
			db.answered = true
			db.pausedUntil = time.Time{}
		}
		db.mu.Unlock()
	}()
}

// dupFile returns another descriptor of f, or nil for a nil file.
func dupFile(f *os.File) (*os.File, error) {
	if f == nil {
		return nil, nil
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int
	var dupErr error
	if err = raw.Control(func(old uintptr) { fd, dupErr = unix.FcntlInt(old, unix.F_DUPFD_CLOEXEC, 0) }); err == nil {
		err = dupErr
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil // #nosec G115 -- the kernel returns no negative descriptor.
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

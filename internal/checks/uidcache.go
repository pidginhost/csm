package checks

import (
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const uidCacheMissTTL = time.Minute

// uidCache reads /etc/passwd again only after it changed: a new account
// can get a removed account's UID.
type uidCache struct {
	lastHomeRead time.Time
	parsed       os.FileInfo // the file m was read from, nil before the first read
	path         string
	mu           sync.RWMutex
	m            map[uint32]string
	byName       map[string]uint32
	homes        map[string]string
}

var defaultUIDCache = newUIDCache("/etc/passwd")

func newUIDCache(path string) *uidCache {
	return &uidCache{path: path, m: map[uint32]string{}, homes: map[string]string{}}
}

// LookupUser returns the username for uid, or "uid:<n>" if not resolvable.
// Safe for concurrent use; the underlying cache is shared across the daemon.
func LookupUser(uid uint32) string { return defaultUIDCache.Lookup(uid) }

// swapDefaultUIDCacheForTest replaces defaultUIDCache with a cache pointed at
// path and returns a function that restores the original. Test-only helper:
// existing tests stub /etc/passwd via osFS, but the cache reads the real file
// directly. This shim lets the tests stage a fixture file and have LookupUser
// read from it.
func swapDefaultUIDCacheForTest(path string) func() {
	prev := defaultUIDCache
	defaultUIDCache = newUIDCache(path)
	return func() { defaultUIDCache = prev }
}

// SwapUIDCacheForTest is the exported form of swapDefaultUIDCacheForTest for
// packages whose producers resolve uids through LookupUser.
func SwapUIDCacheForTest(path string) func() { return swapDefaultUIDCacheForTest(path) }

func (c *uidCache) Lookup(uid uint32) string {
	names, _, _ := c.accounts()
	if name, ok := names[uid]; ok {
		return name
	}
	return fmt.Sprintf("uid:%d", uid)
}

// A reload replaces both maps, so readers can keep this snapshot. Reports
// can use the last known name during a read failure. A crontab watch must
// have a current account before it can omit events for that UID.
func (c *uidCache) accounts() (names map[uint32]string, byName map[string]uint32, current bool) {
	info, err := os.Stat(c.path)
	c.mu.RLock()
	if err != nil || c.readFrom(info) {
		names, byName = c.m, c.byName
		c.mu.RUnlock()
		return names, byName, err == nil
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.readFrom(info) {
		err = c.parseLocked()
	}
	return c.m, c.byName, err == nil
}

// readFrom reports whether the cache holds the file that info describes.
// Caller holds the lock.
func (c *uidCache) readFrom(info os.FileInfo) bool {
	return SameFileVersion(c.parsed, info)
}

// Refresh drops the cache. The next Lookup re-reads /etc/passwd.
func (c *uidCache) Refresh() {
	c.mu.Lock()
	c.m = map[uint32]string{}
	c.byName = nil
	c.homes = map[string]string{}
	c.lastHomeRead = time.Time{}
	c.parsed = nil
	c.mu.Unlock()
}

// HomeDir returns the home directory recorded for name, or "" when the user
// is unknown. Producers use it to tell a hosting account from a system user.
func (c *uidCache) HomeDir(name string) string {
	c.mu.RLock()
	home := c.homes[name]
	fresh := time.Since(c.lastHomeRead) < uidCacheMissTTL
	c.mu.RUnlock()
	if fresh {
		return home
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.lastHomeRead) < uidCacheMissTTL {
		return c.homes[name]
	}
	// A single refresh picks up moved accounts and throttles unknown names.
	_ = c.parseLocked()
	return c.homes[name]
}

// refreshHomes publishes one passwd snapshot for the whole registry walk.
// A later refresh replaces the map, so readers can keep this snapshot.
func (c *uidCache) refreshHomes() (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.parseLocked()
	return c.homes, err
}

// parseLocked replaces the cache contents with a fresh scan. Caller holds the
// write lock.
func (c *uidCache) parseLocked() error {
	c.lastHomeRead = time.Now()
	// Before the read: a change during it is then seen by the next Lookup.
	info, err := os.Stat(c.path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	c.parsed = info
	c.m = make(map[uint32]string)
	c.byName = make(map[string]uint32)
	c.homes = make(map[string]string)
	for uid, fields := range passwdEntries(data) {
		// The first login owns the UID. Additional FTP logins can share it.
		if _, shared := c.m[uid]; !shared {
			c.m[uid] = fields[0]
		}
		if _, known := c.byName[fields[0]]; !known {
			c.byName[fields[0]] = uid
		}
		if len(fields) >= 6 {
			c.homes[fields[0]] = fields[5]
		}
	}
	return nil
}

func passwdEntries(data []byte) iter.Seq2[uint32, []string] {
	return func(yield func(uint32, []string) bool) {
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.SplitN(line, ":", 7)
			if len(fields) < 3 {
				continue
			}
			uid64, err := strconv.ParseUint(fields[2], 10, 32)
			if err != nil {
				continue
			}
			if !yield(uint32(uid64), fields) {
				return
			}
		}
	}
}

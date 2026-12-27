package store

import (
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// externalScriptsBucket remembers every external <script src> host seen in
// a site's wp_options, keyed "<site>|<option>|<host>" -> RFC3339 first-seen
// time, plus "<site>|" -> baseline completion time, "<site>#stored" -> time
// of the first scan that also read escaped markup and "<site>#pages" -> time
// of the first scan that read every row. The structural
// classifier only flags attacker markers, so a loader on an unremarkable
// HTTPS host is invisible to it; remembering hosts lets the scan report a
// host the first time it appears after the site's baseline, once.
const externalScriptsBucket = "db:external_scripts"

func externalScriptKey(site, option, host string) []byte {
	return []byte(site + "|" + option + "|" + host)
}

func externalScriptBaselineKey(site string) []byte {
	return []byte(site + "|")
}

func storedScriptsKey(site string) []byte {
	return []byte(site + "#stored")
}

func scriptPagesKey(site string) []byte {
	return []byte(site + "#pages")
}

// StoredScriptsKnown reports whether the site's inventory includes the hosts
// in escaped markup and SVG scripts. Releases that could not read them left
// an inventory without them.
func (db *DB) StoredScriptsKnown(site string) bool {
	return db.hasExternalScriptKey(storedScriptsKey(site))
}

// ScriptPagesKnown reports whether the site's inventory includes the hosts
// behind the first page of options, where earlier releases stopped.
func (db *DB) ScriptPagesKnown(site string) bool {
	return db.hasExternalScriptKey(scriptPagesKey(site))
}

// ExternalScriptsBaselined reports whether the site's first scan is complete,
// so that a host without a record counts as new.
func (db *DB) ExternalScriptsBaselined(site string) bool {
	return db.hasExternalScriptKey(externalScriptBaselineKey(site))
}

// ExternalScriptSeen reports whether host is recorded for (site, option).
func (db *DB) ExternalScriptSeen(site, option, host string) bool {
	return db.hasExternalScriptKey(externalScriptKey(site, option, host))
}

func (db *DB) hasExternalScriptKey(key []byte) bool {
	if db == nil || db.bolt == nil {
		return false
	}
	found := false
	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(externalScriptsBucket))
		found = b != nil && b.Get(key) != nil
		return nil
	})
	return found
}

// MarkExternalScriptSeen records host for (site, option) and reports whether
// it is new. Nothing is new until FinishExternalScriptBaseline has run for
// the site: the first scan records what is already there without reporting
// it, the way file_index treats its first pass.
func (db *DB) MarkExternalScriptSeen(site, option, host string, now time.Time) (bool, error) {
	if db == nil || db.bolt == nil {
		return false, nil
	}
	isNew := false
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(externalScriptsBucket))
		if err != nil {
			return err
		}
		key := externalScriptKey(site, option, host)
		if b.Get(key) != nil {
			return nil
		}
		isNew = b.Get(externalScriptBaselineKey(site)) != nil
		return b.Put(key, []byte(now.UTC().Format(time.RFC3339)))
	})
	return isNew, err
}

// ExternalScript is one script host in one option of a site.
type ExternalScript struct{ Site, Option, Host string }

// MarkExternalScriptsSeen records hosts that were already reported, all in
// one write. A host too long for a key is left out and counts as new again.
func (db *DB) MarkExternalScriptsSeen(scripts []ExternalScript, now time.Time) error {
	if db == nil || db.bolt == nil {
		return nil
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(externalScriptsBucket))
		if err != nil {
			return err
		}
		for _, s := range scripts {
			key := externalScriptKey(s.Site, s.Option, s.Host)
			if b.Get(key) != nil {
				continue
			}
			err = b.Put(key, []byte(now.UTC().Format(time.RFC3339)))
			if err != nil && !errors.Is(err, bolterrors.ErrKeyTooLarge) {
				return err
			}
		}
		return nil
	})
}

// FinishExternalScriptBaseline marks the site's first scan as complete, so
// hosts recorded from now on count as new. allRows says that the scan read
// every row.
func (db *DB) FinishExternalScriptBaseline(site string, allRows bool, now time.Time) error {
	if db == nil || db.bolt == nil {
		return nil
	}
	keys := [][]byte{externalScriptBaselineKey(site), storedScriptsKey(site)}
	if allRows {
		keys = append(keys, scriptPagesKey(site))
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(externalScriptsBucket))
		if err != nil {
			return err
		}
		for _, key := range keys {
			if b.Get(key) != nil {
				continue
			}
			if err = b.Put(key, []byte(now.UTC().Format(time.RFC3339))); err != nil {
				return err
			}
		}
		return nil
	})
}

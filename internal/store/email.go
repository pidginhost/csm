package store

import (
	"bytes"
	"time"

	bolt "go.etcd.io/bbolt"
)

// GeoHistory tracks the countries from which a mailbox has logged in.
type GeoHistory struct {
	Countries  map[string]int64 `json:"countries"`
	LoginCount int              `json:"login_count"`
	// NewSince dates the first login in a newly learned country. Countries
	// holds the last, which may be later than a buffered SMTP submission.
	NewSince map[string]time.Time `json:"new_since,omitempty"`
	// Networks holds the last use of each kind of network that hides the
	// country, by login or send.
	Networks map[string]int64 `json:"networks,omitempty"`
	// Webmail is the mailbox's last webmail login. Webmail reaches the mail
	// server over loopback, so its sends carry no address of their own.
	Webmail *WebmailLogin `json:"webmail,omitempty"`
}

// WebmailLogin is where and when a mailbox last logged in to webmail.
type WebmailLogin struct {
	IP      string    `json:"ip"`
	Country string    `json:"country"`
	At      time.Time `json:"at"`
	// New marks a login from a country new for the mailbox.
	New bool `json:"new,omitempty"`
}

// SetGeoHistory stores geo login history for a mailbox in the email:geo bucket.
func (db *DB) SetGeoHistory(mailbox string, h GeoHistory) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return db.putGeoHistory(tx.Bucket([]byte("email:geo")), MailboxEvidenceKey(mailbox), h)
	})
}

// GetGeoHistory retrieves geo login history for a mailbox.
// Returns the entry and true if found, or a zero value and false if not.
func (db *DB) GetGeoHistory(mailbox string) (GeoHistory, bool) {
	var h GeoHistory
	var found bool

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		h, found, err = db.readGeoHistory(tx.Bucket([]byte("email:geo")), MailboxEvidenceKey(mailbox))
		return err
	})

	return h, found
}

// SetForwarderHash stores a forwarder config hash in the email:fwd bucket.
func (db *DB) SetForwarderHash(key, hash string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("email:fwd"))
		return b.Put([]byte(key), []byte(hash))
	})
}

// GetForwarderHash retrieves a forwarder config hash.
// Returns the hash and true if found, or an empty string and false if not.
func (db *DB) GetForwarderHash(key string) (string, bool) {
	var hash string
	var found bool

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("email:fwd"))
		v := b.Get([]byte(key))
		if v == nil {
			return nil
		}
		hash = string(v)
		found = true
		return nil
	})

	return hash, found
}

// GetEmailPWLastRefresh reads the last email password-check refresh timestamp
// from the meta bucket. Returns the zero time if not set.
func (db *DB) GetEmailPWLastRefresh() time.Time {
	var t time.Time

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		v := b.Get([]byte("email:pw_last_refresh"))
		if v == nil {
			return nil
		}
		parsed, err := time.Parse(time.RFC3339, string(v))
		if err != nil {
			return nil //nolint:nilerr // skip corrupt entry
		}
		t = parsed
		return nil
	})

	return t
}

// SetEmailPWLastRefresh writes the email password-check refresh timestamp
// to the meta bucket.
func (db *DB) SetEmailPWLastRefresh(t time.Time) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		return b.Put([]byte("email:pw_last_refresh"), []byte(t.Format(time.RFC3339)))
	})
}

// GetMetaString reads a string value from the meta bucket.
// Returns an empty string if the key is not found.
func (db *DB) GetMetaString(key string) string {
	val, _ := db.ReadMetaString(key)
	return val
}

// ReadMetaString distinguishes an absent key from a failed read for callers
// that must not treat unavailable metadata as permission to repeat an action.
func (db *DB) ReadMetaString(key string) (string, error) {
	var val string

	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		v := b.Get([]byte(key))
		if v == nil {
			return nil
		}
		val = string(v)
		return nil
	})

	return val, err
}

// SetMetaString writes a string value to the meta bucket.
func (db *DB) SetMetaString(key, val string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		return b.Put([]byte(key), []byte(val))
	})
}

// ClaimReputationReport reserves one daily notice per outbound address.
// Remote replies supply the keys, so discard yesterday's keys on rollover.
func (db *DB) ClaimReputationReport(ip, day string) (bool, error) {
	const prefix = "email:reputation_report:"
	key := []byte(prefix + ip)
	claimed := false
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		marker := []byte("email:reputation_report_day")
		if last := string(b.Get(marker)); last > day {
			return nil
		} else if last != day {
			var stale [][]byte
			c := b.Cursor()
			for k, v := c.Seek([]byte(prefix)); bytes.HasPrefix(k, []byte(prefix)); k, v = c.Next() {
				if string(v) < day {
					stale = append(stale, bytes.Clone(k))
				}
			}
			for _, k := range stale {
				if err := b.Delete(k); err != nil {
					return err
				}
			}
			if err := b.Put(marker, []byte(day)); err != nil {
				return err
			}
		}
		if string(b.Get(key)) >= day {
			return nil
		}
		claimed = true
		return b.Put(key, []byte(day))
	})
	return claimed && err == nil, err
}

package store

import (
	"encoding/json"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// senderProfileBucket holds one SenderProfile per authenticated mail account.
const senderProfileBucket = "email:sender"

// SenderDay summarises one UTC day of authenticated sends for a mailbox. The
// distinct sets are capped by the writer, so a counted value is a floor once
// the cap is reached.
type SenderDay struct {
	Sends int `json:"sends"`
	// IPs are the distinct source addresses seen.
	IPs []string `json:"ips,omitempty"`
	// MaxHourIPs is the most distinct source addresses seen inside any one
	// rolling hour of the day.
	MaxHourIPs int `json:"max_hour_ips"`
	// Countries are the distinct source countries resolved for the day.
	Countries []string `json:"countries,omitempty"`
	// Recipients are the distinct envelope recipients, lower-cased.
	Recipients []string `json:"recipients,omitempty"`
	// SingleRecipients excludes bulk announcements from individual fan-out.
	SingleRecipients []string `json:"single_recipients,omitempty"`
}

// SenderProfile is a mailbox's recent sending history keyed by UTC day
// ("2006-01-02"). The realtime detector compares today against the prior
// days to judge whether a change in sources or fan-out is the owner's habit
// or someone else's.
type SenderProfile struct {
	Days map[string]*SenderDay `json:"days"`
	// Countries maps each source country of an expired day to the last day
	// it was seen, so a country outlives the daily history.
	Countries map[string]string `json:"countries,omitempty"`
}

// Expire moves the countries of days before oldest into Countries, each at
// the last day it was seen, and forgets countries last seen before
// oldestCountry. It reports whether the profile changed.
func (p *SenderProfile) Expire(oldest, oldestCountry string) bool {
	changed := false
	for key, day := range p.Days {
		if key >= oldest {
			continue
		}
		if day != nil {
			for _, country := range day.Countries {
				if p.Countries == nil {
					p.Countries = map[string]string{}
				}
				if key > p.Countries[country] {
					p.Countries[country] = key
				}
			}
		}
		delete(p.Days, key)
		changed = true
	}
	for country, last := range p.Countries {
		if last < oldestCountry {
			delete(p.Countries, country)
			changed = true
		}
	}
	return changed
}

// Forget keeps only the send count of each day from the given one on, and
// drops countries last seen in that span. The days still count as activity,
// but where they came from and how much they sent no longer set the bar.
func (p *SenderProfile) Forget(from string) {
	for key, day := range p.Days {
		if key >= from && day != nil {
			p.Days[key] = &SenderDay{Sends: day.Sends}
		}
	}
	for country, last := range p.Countries {
		if last >= from {
			delete(p.Countries, country)
		}
	}
}

// SenderProfileKeys returns the stored spellings of a mailbox. Authentication
// logs can vary in case while cPanel suspends and releases the same mailbox.
func (db *DB) SenderProfileKeys(mailbox string) ([]string, error) {
	var keys []string
	err := db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(senderProfileBucket)).ForEach(func(k, _ []byte) error {
			if strings.EqualFold(string(k), mailbox) {
				keys = append(keys, string(k))
			}
			return nil
		})
	})
	return keys, err
}

// SetSenderProfile stores the sending profile for a mailbox.
func (db *DB) SetSenderProfile(mailbox string, p SenderProfile) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		val, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(senderProfileBucket)).Put([]byte(mailbox), val)
	})
}

// GetSenderProfile retrieves the sending profile for a mailbox. A missing
// profile is empty; unreadable history is an error, never a fresh baseline.
func (db *DB) GetSenderProfile(mailbox string) (SenderProfile, error) {
	var p SenderProfile
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(senderProfileBucket)).Get([]byte(mailbox))
		if v == nil {
			return nil
		}
		return json.Unmarshal(v, &p)
	})
	if err != nil {
		return SenderProfile{}, err
	}
	return p, nil
}

// PruneSenderProfiles expires old days and countries even for mailboxes that
// never send again; see SenderProfile.Expire. Empty profiles are removed
// instead of retaining recipient history.
// The walk only collects; bbolt leaves a cursor undefined once the bucket it
// traverses is written, so every write happens after the walk.
func (db *DB) PruneSenderProfiles(oldest, oldestCountry string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(senderProfileBucket))
		var expired [][]byte
		rewritten := map[string][]byte{}
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			var p SenderProfile
			if err := json.Unmarshal(value, &p); err != nil {
				return err
			}
			changed := p.Expire(oldest, oldestCountry)
			switch {
			case len(p.Days) == 0 && len(p.Countries) == 0:
				expired = append(expired, append([]byte(nil), key...))
			case changed:
				encoded, err := json.Marshal(p)
				if err != nil {
					return err
				}
				rewritten[string(key)] = encoded
			}
		}
		for _, key := range expired {
			if err := bucket.Delete(key); err != nil {
				return err
			}
		}
		for key, encoded := range rewritten {
			if err := bucket.Put([]byte(key), encoded); err != nil {
				return err
			}
		}
		return nil
	})
}

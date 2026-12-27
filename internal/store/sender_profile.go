package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// ErrDamagedRow marks a prune that finished but left a row it cannot decode.
var ErrDamagedRow = errors.New("damaged row")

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
	// On the day of a false alarm, keep the full day for future history,
	// but judge only fresh sends against what the operator accepted.
	FalseAlarm *SenderFalseAlarm `json:"false_alarm,omitempty"`
	// Countries maps each source country of an expired day to the last day
	// it was seen, so a country outlives the daily history.
	Countries map[string]string `json:"countries,omitempty"`
}

type SenderFalseAlarm struct {
	Day        string    `json:"day"`
	MaxHourIPs int       `json:"max_hour_ips"`
	DayIPs     int       `json:"day_ips"`
	Recipients int       `json:"recipients"`
	Countries  []string  `json:"countries,omitempty"`
	Current    SenderDay `json:"current"`
}

// Expire moves the countries of days before oldest into Countries, each at
// the last day it was seen, and forgets countries last seen before
// oldestCountry. It reports whether the profile changed.
func (p *SenderProfile) Expire(oldest, oldestCountry string) bool {
	changed := false
	if p.FalseAlarm != nil && p.FalseAlarm.Day < oldest {
		p.FalseAlarm = nil
		changed = true
	}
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
	if p.FalseAlarm != nil && p.FalseAlarm.Day >= from {
		p.FalseAlarm = nil
	}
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

// AcceptReleaseDay retains the full UTC day for future history. Today's
// detector starts with fresh counters and the accepted volume and countries.
func (p *SenderProfile) AcceptReleaseDay(today string) {
	if day := p.Days[today]; day != nil {
		p.FalseAlarm = &SenderFalseAlarm{
			Day: today, MaxHourIPs: day.MaxHourIPs, DayIPs: len(day.IPs),
			Recipients: len(day.Recipients), Countries: slices.Clone(day.Countries),
		}
	}
}

// MailboxSenderProfiles returns the readable spellings and the first decoding
// error. A failed transaction returns nil so callers can distinguish it from
// an external release with damaged history that must remain unreadable.
func (db *DB) MailboxSenderProfiles(mailbox string) (map[string]SenderProfile, error) {
	mailbox = MailboxEvidenceKey(mailbox)
	profiles := make(map[string]SenderProfile)
	var damaged error
	err := db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(senderProfileBucket)).ForEach(func(k, v []byte) error {
			if MailboxEvidenceKey(string(k)) == mailbox {
				var p SenderProfile
				if err := json.Unmarshal(v, &p); err == nil {
					profiles[string(k)] = p
				} else if damaged == nil {
					damaged = fmt.Errorf("load sender profile for %s: %w", k, err)
				}
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return profiles, damaged
}

// SetSenderProfile stores the sending profile for a mailbox.
func (db *DB) SetSenderProfile(mailbox string, p SenderProfile) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return putSenderProfile(tx, mailbox, p)
	})
}

func putSenderProfile(tx *bolt.Tx, mailbox string, p SenderProfile) error {
	val, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(senderProfileBucket)).Put([]byte(mailbox), val)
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
// instead of retaining recipient history. A damaged profile stays, because it
// must not turn into a fresh baseline, and is reported after the rest expired.
// The walk only collects; bbolt leaves a cursor undefined once the bucket it
// traverses is written, so every write happens after the walk.
func (db *DB) PruneSenderProfiles(oldest, oldestCountry string) error {
	var damaged error
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(senderProfileBucket))
		var expired [][]byte
		rewritten := map[string][]byte{}
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			var p SenderProfile
			if err := json.Unmarshal(value, &p); err != nil {
				if damaged == nil {
					damaged = fmt.Errorf("%w: sender profile for %q: %w", ErrDamagedRow, key, err)
				}
				continue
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
	if err != nil {
		return err
	}
	return damaged
}

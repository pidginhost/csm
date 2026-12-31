package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Suspension kinds and the parts a mail server applied.
const (
	SuspensionKindMailbox = "mailbox" // one mailbox's logins and/or outgoing mail
	SuspensionKindAccount = "account" // a hosting account's outgoing mail hold

	AppliedSuspendLogin    = "suspend_login"
	AppliedSuspendOutgoing = "suspend_outgoing"
	AppliedHoldOutgoing    = "hold_outgoing"
	AppliedDisableSignIn   = "disable_signin"
)

const mailboxSuspensionsBucket = "mail:suspensions"

// mailboxSuspensionRetention keeps a released row visible for context before
// the next write prunes it.
const mailboxSuspensionRetention = 30 * 24 * time.Hour

// ErrMailboxSuspensionNotFound reports an ID with no stored suspension.
var ErrMailboxSuspensionNotFound = errors.New("mailbox suspension not found")

// MailboxSuspension records one suspension CSM made, so it can be listed and
// released. Subject is the identity the trigger named: a mailbox, a bare
// hosting account, or a domain whose owner was held.
type MailboxSuspension struct {
	ID          string     `json:"id"`
	Backend     string     `json:"backend"`
	Subject     string     `json:"subject"`
	Kind        string     `json:"kind"`
	Account     string     `json:"account,omitempty"`
	Ref         string     `json:"ref,omitempty"` // the mail server's id for what was suspended
	Applied     []string   `json:"applied"`
	Check       string     `json:"check"`
	Reason      string     `json:"reason"`
	SuspendedAt time.Time  `json:"suspended_at"`
	ReleasedAt  *time.Time `json:"released_at,omitempty"`
	ReleasedBy  string     `json:"released_by,omitempty"`
	// A suppression interrupted cPanel after it stopped logins. Applied
	// alone cannot distinguish this from an outgoing hold owned by someone else.
	OutgoingPending bool `json:"outgoing_pending,omitempty"`
	// Preserve the boundary when evidence expires or a restriction has to
	// be reapplied before its previous release can be confirmed.
	IncidentStart time.Time `json:"incident_start,omitzero"`
	// RecentMailboxSuspensions preserves allowance usage when an account
	// hold replaces this response or an alias changes its domain.
	// Nil means an older row; an empty list means its usage has expired.
	RecentMailboxSuspensions []MailboxSuspensionEvent `json:"recent_mailbox_suspensions"`
}

// MailboxSuspensionEvent retains the latest mailbox suspension in each
// hosting account or unowned domain for this response identity.
type MailboxSuspensionEvent struct {
	Subject     string    `json:"subject"`
	Account     string    `json:"account,omitempty"`
	SuspendedAt time.Time `json:"suspended_at"`
}

// MailboxSuspensionID is the stable key of a subject on one mail server.
// Mail identities compare case-insensitively.
func MailboxSuspensionID(backend, subject string) string {
	key := strings.ToLower(subject)
	if strings.Contains(subject, "@") {
		key = MailboxEvidenceKey(subject)
	}
	sum := sha256.Sum256([]byte(backend + "\x00" + key))
	return hex.EncodeToString(sum[:8])
}

// PutMailboxSuspension upserts s by its ID and prunes released rows older
// than the retention period.
func (db *DB) PutMailboxSuspension(s MailboxSuspension) error {
	payload, err := json.Marshal(s)
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-mailboxSuspensionRetention)
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(mailboxSuspensionsBucket))
		var stale [][]byte
		if err := b.ForEach(func(k, v []byte) error {
			var old MailboxSuspension
			if json.Unmarshal(v, &old) == nil && old.ReleasedAt != nil && old.ReleasedAt.Before(cutoff) {
				stale = append(stale, append([]byte(nil), k...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range stale {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return b.Put([]byte(s.ID), payload)
	})
}

// GetMailboxSuspension returns the suspension stored under id.
func (db *DB) GetMailboxSuspension(id string) (MailboxSuspension, bool, error) {
	var s MailboxSuspension
	var found bool
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(mailboxSuspensionsBucket)).Get([]byte(id))
		if v == nil {
			return nil
		}
		found = true
		return json.Unmarshal(v, &s)
	})
	return s, found, err
}

// ListMailboxSuspensions returns every stored suspension, newest first.
// On a decode error it still returns readable rows for log replay. A
// damaged release date is zero, distinct from an open suspension (nil).
func (db *DB) ListMailboxSuspensions() ([]MailboxSuspension, error) {
	var out []MailboxSuspension
	var damaged error
	err := db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(mailboxSuspensionsBucket)).ForEach(func(k, v []byte) error {
			var s MailboxSuspension
			if err := json.Unmarshal(v, &s); err == nil {
				out = append(out, s)
				return nil
			} else if damaged == nil {
				damaged = fmt.Errorf("mailbox suspension %s: %w", k, err)
			}
			// Read the whole row again without the date. Unmarshal may
			// have stopped before the actor or even the subject.
			var rest struct {
				MailboxSuspension
				ReleasedAt json.RawMessage `json:"released_at"`
			}
			if json.Unmarshal(v, &rest) == nil && len(rest.ReleasedAt) > 0 {
				rest.MailboxSuspension.ReleasedAt = &time.Time{}
				out = append(out, rest.MailboxSuspension)
			}
			return nil
		})
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].SuspendedAt.After(out[j].SuspendedAt) })
	return out, errors.Join(err, damaged)
}

// MarkMailboxSuspensionReleased commits the cleaned profiles, ledger cutoff
// and release record together.
func (db *DB) MarkMailboxSuspensionReleased(id string, at time.Time, by string, profiles map[string]SenderProfile) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(mailboxSuspensionsBucket))
		v := b.Get([]byte(id))
		if v == nil {
			return fmt.Errorf("%w: %s", ErrMailboxSuspensionNotFound, id)
		}
		var s MailboxSuspension
		if err := json.Unmarshal(v, &s); err != nil {
			return err
		}
		// Save the release cutoff with the new state. Buffered evidence cannot
		// start another incident, including when the backend is unavailable.
		if strings.Contains(s.Subject, "@") {
			marker, err := json.Marshal(MailboxEvidence{ClearedAt: at})
			if err != nil {
				return err
			}
			evidence := tx.Bucket([]byte(mailboxEvidenceBucket))
			key := MailboxEvidenceKey(s.Subject)
			var ledger MailboxEvidence
			if raw := evidence.Get([]byte(key)); raw != nil && json.Unmarshal(raw, &ledger) == nil {
				if first := ledger.earliestSignal(time.Time{}); !first.IsZero() {
					if err := preserveSuspendedIncidentStarts(tx, map[string]time.Time{key: first}); err != nil {
						return err
					}
				}
			}
			if err := evidence.Put([]byte(key), marker); err != nil {
				return err
			}
		}
		for mailbox, profile := range profiles {
			if err := putSenderProfile(tx, mailbox, profile); err != nil {
				return err
			}
		}
		s.ReleasedAt, s.ReleasedBy = &at, by
		s.OutgoingPending = false
		payload, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return b.Put([]byte(id), payload)
	})
}

// preserveSuspendedIncidentStarts runs in the transaction removing evidence.
// A batch expiry walks the suspensions once, including Stalwart rows whose ID
// is an account ID hash while the evidence uses the login address.
func preserveSuspendedIncidentStarts(tx *bolt.Tx, lost map[string]time.Time) error {
	if len(lost) == 0 {
		return nil
	}
	b := tx.Bucket([]byte(mailboxSuspensionsBucket))
	var updates []MailboxSuspension
	if err := b.ForEach(func(_, v []byte) error {
		var s MailboxSuspension
		// A damaged suspension has no readable identity. Leave its row
		// intact while other mailboxes continue recording evidence.
		if json.Unmarshal(v, &s) == nil && s.ReleasedAt == nil {
			first, ok := lost[MailboxEvidenceKey(s.Subject)]
			if ok && (s.IncidentStart.IsZero() || first.Before(s.IncidentStart)) {
				s.IncidentStart = first
				updates = append(updates, s)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, s := range updates {
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(s.ID), data); err != nil {
			return err
		}
	}
	return nil
}

// MailboxIncidentStart reads the open suspension and the live ledger in one
// snapshot, so a concurrent expiry cannot move a signal between the two reads.
func (db *DB) MailboxIncidentStart(id string, window time.Duration) (time.Time, error) {
	var start time.Time
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(mailboxSuspensionsBucket)).Get([]byte(id))
		if v == nil {
			return ErrMailboxSuspensionNotFound
		}
		var s MailboxSuspension
		if err := json.Unmarshal(v, &s); err != nil {
			return err
		}
		start = s.SuspendedAt.Add(-window)
		if !s.IncidentStart.IsZero() && s.IncidentStart.Before(start) {
			start = s.IncidentStart
		}
		if v := tx.Bucket([]byte(mailboxEvidenceBucket)).Get([]byte(MailboxEvidenceKey(s.Subject))); v != nil {
			var e MailboxEvidence
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			start = e.earliestSignal(start)
		}
		return nil
	})
	return start, err
}

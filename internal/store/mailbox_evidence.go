package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// mailboxEvidenceBucket holds one MailboxEvidence per mailbox, keyed by the
// lower-cased address.
const mailboxEvidenceBucket = "mail:evidence"

// MailboxEvidenceKey folds ASCII case in mailbox addresses. Unicode folding could
// identify an unrelated login as an ASCII mailbox.
func MailboxEvidenceKey(account string) string {
	if !strings.Contains(account, "@") {
		return account
	}
	return FoldMailName(account)
}

// FoldMailName compares mailbox addresses, domains and their rule patterns
// with the same ASCII folding as the mailbox ledger.
func FoldMailName(name string) string {
	b := []byte(name)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// MailboxCountry keeps the times that can form a country pair. A webmail
// submission belongs in the row's total but does not move these times.
type MailboxCountry struct {
	FirstLogin time.Time `json:"first_login,omitzero"`
	LastLogin  time.Time `json:"last_login,omitzero"`
	// EarlierSends precede LastSend, in time order. A delayed login
	// may disqualify one or more of the latest sends.
	EarlierSends []time.Time `json:"earlier_sends,omitempty"`
}

// MailboxSignal is one kind of compromise evidence seen for a mailbox. Key
// tells repeats of the same evidence (one country, one redirect target)
// apart from new evidence of that kind.
type MailboxSignal struct {
	LastDatedRedirect time.Time `json:"last_dated_redirect,omitzero"`
	// LastSend is the latest mail sent from a new country no login had made
	// known. Rows stored before the field existed read as logins.
	LastSend time.Time       `json:"last_send,omitzero"`
	Country  *MailboxCountry `json:"country,omitempty"`
	Overflow bool            `json:"overflow,omitempty"`
	Kind     string          `json:"kind"`
	Key      string          `json:"key,omitempty"`
	First    time.Time       `json:"first"`
	Last     time.Time       `json:"last"`
	Count    int             `json:"count"`
	Detail   string          `json:"detail"`
}

// MailboxEvidence is a mailbox's compromise ledger. ReportedAt marks the
// incident already reported, so the same evidence never reports twice.
// LastNewCountry outlives the signals: a redirect is dated against it.
type MailboxEvidence struct {
	Signals        []MailboxSignal `json:"signals,omitempty"`
	LastNewCountry time.Time       `json:"last_new_country,omitzero"`
	// GroupedCountries remembers notices after the named rows overflow.
	// These countries never contribute to a pair.
	GroupedCountries map[string]time.Time `json:"grouped_countries,omitempty"`
	ClearedAt        time.Time            `json:"cleared_at,omitzero"`
	ReportedAt       *time.Time           `json:"reported_at,omitempty"`
	// LegacyPairUntil preserves a report made before sends were marked
	// even when a new observation merges into one of its rows.
	LegacyPairUntil time.Time `json:"legacy_pair_until,omitzero"`
	// Sending is handled once a restriction stops the mailbox or sending
	// evidence has had its own response. A withheld login response is not
	// enough, including after a restart.
	SendingHandled bool `json:"sending_handled,omitempty"`
	// MutedReport says a suppression rule held the response back when the
	// incident was reported, so a newly guessed login can still get one.
	MutedReport bool `json:"muted_report,omitempty"`
}

// earliestSignal returns the first dated observation, or the supplied
// boundary if every signal is later.
func (e MailboxEvidence) earliestSignal(boundary time.Time) time.Time {
	for _, signal := range e.Signals {
		if !signal.First.IsZero() && (boundary.IsZero() || signal.First.Before(boundary)) {
			boundary = signal.First
		}
	}
	return boundary
}

func (e MailboxEvidence) lostFirst(first time.Time) bool {
	if first.IsZero() {
		return false
	}
	next := e.earliestSignal(time.Time{})
	return next.IsZero() || next.After(first)
}

func (e MailboxEvidence) empty() bool {
	return len(e.Signals) == 0 && e.LastNewCountry.IsZero() && e.ReportedAt == nil && e.ClearedAt.IsZero()
}

// UpdateMailboxEvidence applies fn to a mailbox's ledger in one write
// transaction and returns the result. An empty result removes the row. An
// unreadable row is an error and fn never runs: damaged evidence must not
// be replaced by a fresh ledger that forgets an open incident.
func (db *DB) UpdateMailboxEvidence(mailbox string, fn func(*MailboxEvidence)) (MailboxEvidence, error) {
	key := []byte(MailboxEvidenceKey(mailbox))
	var e MailboxEvidence
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(mailboxEvidenceBucket))
		if v := b.Get(key); v != nil {
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
		}
		first := e.earliestSignal(time.Time{})
		fn(&e)
		if e.lostFirst(first) {
			if err := preserveSuspendedIncidentStarts(tx, map[string]time.Time{string(key): first}); err != nil {
				return err
			}
		}
		if e.empty() {
			return b.Delete(key)
		}
		val, err := json.Marshal(e)
		if err != nil {
			return err
		}
		return b.Put(key, val)
	})
	if err != nil {
		return MailboxEvidence{}, err
	}
	return e, nil
}

// GetMailboxEvidence reads the current ledger after a waiter obtains the
// response lock. Release may have cleared the evidence while it waited.
func (db *DB) GetMailboxEvidence(mailbox string) (MailboxEvidence, error) {
	var e MailboxEvidence
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(mailboxEvidenceBucket)).Get([]byte(MailboxEvidenceKey(mailbox)))
		if v == nil {
			return nil
		}
		return json.Unmarshal(v, &e)
	})
	return e, err
}

// PruneMailboxEvidence applies fn to every ledger and removes the ones it
// leaves empty, so a mailbox that never sends again does not keep evidence.
// The walk only collects; bbolt leaves a cursor undefined once its bucket
// is written.
func (db *DB) PruneMailboxEvidence(fn func(mailbox string, e *MailboxEvidence)) error {
	var damaged error
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(mailboxEvidenceBucket))
		var expired [][]byte
		rewritten := map[string][]byte{}
		lost := make(map[string]time.Time)
		cursor := b.Cursor()
		for k, v := cursor.First(); k != nil; k, v = cursor.Next() {
			var e MailboxEvidence
			if err := json.Unmarshal(v, &e); err != nil {
				if damaged == nil {
					damaged = fmt.Errorf("%w: mailbox evidence for %q: %w", ErrDamagedRow, k, err)
				}
				continue
			}
			first := e.earliestSignal(time.Time{})
			fn(string(k), &e)
			if e.lostFirst(first) {
				lost[string(k)] = first
			}
			if e.empty() {
				expired = append(expired, append([]byte(nil), k...))
				continue
			}
			val, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if !bytes.Equal(v, val) {
				rewritten[string(k)] = val
			}
		}
		if err := preserveSuspendedIncidentStarts(tx, lost); err != nil {
			return err
		}
		for _, k := range expired {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		for k, val := range rewritten {
			if err := b.Put([]byte(k), val); err != nil {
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

package store

import (
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestMailboxIncidentSurvivesLedgerReplacement(t *testing.T) {
	for _, change := range []string{"observation", "release"} {
		t.Run(change, func(t *testing.T) {
			db := openTestDB(t)
			s := testSuspension("Sales@example.com", time.Now())
			first := s.SuspendedAt.Add(-72 * time.Hour)
			if err := db.PutMailboxSuspension(s); err != nil {
				t.Fatal(err)
			}
			if _, err := db.UpdateMailboxEvidence(s.Subject, func(e *MailboxEvidence) { e.Signals = []MailboxSignal{{First: first, Last: first}} }); err != nil {
				t.Fatal(err)
			}
			if change == "observation" {
				// Damage to an unrelated suspension must not stop new evidence.
				if err := db.bolt.Update(func(tx *bolt.Tx) error {
					return tx.Bucket([]byte(mailboxSuspensionsBucket)).Put([]byte("other"), []byte("{"))
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := db.UpdateMailboxEvidence(s.Subject, func(e *MailboxEvidence) { e.Signals = []MailboxSignal{{First: s.SuspendedAt, Last: s.SuspendedAt}} }); err != nil {
					t.Fatal(err)
				}
			} else {
				// Two suspension IDs may name one address after a Stalwart reassignment.
				other := s
				other.ID = "other"
				other.Subject = "SALES@example.com"
				if err := db.PutMailboxSuspension(other); err != nil {
					t.Fatal(err)
				}
				if err := db.MarkMailboxSuspensionReleased(other.ID, time.Now(), "operator", nil); err != nil {
					t.Fatal(err)
				}
			}
			start, err := db.MailboxIncidentStart(s.ID, time.Hour)
			if err != nil || !start.Equal(first) {
				t.Fatalf("incident starts at %v, want %v (%v)", start, first, err)
			}
		})
	}
}

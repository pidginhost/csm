package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// ReputationSighting identifies one reputation producer record and dates its
// retention. A skipped scan or an expired provider verdict does not retire it.
type ReputationSighting struct {
	ID admission.EvidenceID
	At time.Time
}

func (r ReputationSighting) Key() string {
	return TimeKey(r.At, 0) + string(r.ID)
}

// PinReputationIntel returns the first claim for each sighting in claims.
// Concurrent scanners must agree before either can publish its findings.
func (db *DB) PinReputationIntel(claims map[ReputationSighting]admission.IntelRef, oldest time.Time) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("reputation:sightings"))
		if err != nil {
			return err
		}
		cutoff := []byte(TimeKey(oldest, 0))
		cursor := b.Cursor()
		for k, _ := cursor.First(); k != nil && bytes.Compare(k, cutoff) < 0; k, _ = cursor.First() {
			if err := cursor.Delete(); err != nil {
				return err
			}
		}
		for sighting, intel := range claims {
			key := []byte(sighting.Key())
			if v := b.Get(key); v != nil {
				var first admission.IntelRef
				if err := json.Unmarshal(v, &first); err != nil {
					return err
				}
				claims[sighting] = first
				continue
			}
			// A ledger populated before the producer kept claims already
			// holds the authoritative original for this observation.
			if tx.Bucket([]byte(admissionEvidenceBucket)) != nil {
				e, err := loadStoredEvidence(tx, sighting.ID)
				switch {
				case err == nil:
					intel, _ = e.Intel()
				case !errors.Is(err, admission.ErrEvidenceUnpublished):
					return err
				}
			}
			data, err := json.Marshal(intel)
			if err != nil {
				return err
			}
			if err := b.Put(key, data); err != nil {
				return err
			}
			claims[sighting] = intel
		}
		return nil
	})
}

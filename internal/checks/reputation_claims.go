package checks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/checkpolicy"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
)

// Only the intel that first corroborated a record belongs in its evidence.
// The public finding still describes the current provider's verdict.
func pinReputationIntel(findings []alert.Finding, db *store.DB, dir string, now time.Time) {
	claims := make(map[store.ReputationSighting]admission.IntelRef)
	sightings := make(map[int]store.ReputationSighting)
	for i, f := range findings {
		o := f.Observation
		if o.Producer != string(checkpolicy.ProducerReputationScan) || f.Intel == nil {
			continue
		}
		target, err := admission.CanonicalAddress(f.SourceIP, admission.Caps{IPv6: true})
		if err != nil {
			continue
		}
		s := store.ReputationSighting{ID: observationRef(o).EvidenceID(checkpolicy.ProducerReputationScan, f.Check, target), At: o.ObservedAt}
		claims[s] = *f.Intel
		sightings[i] = s
	}
	if len(claims) == 0 {
		return
	}
	oldest := now.Add(-reputationSightingWindow)
	var err error
	if db != nil {
		err = db.PinReputationIntel(claims, oldest)
	} else {
		err = pinFlatReputationIntel(dir, claims, oldest)
	}
	if err != nil {
		csmlog.Warn("reputation: could not persist sighting intel", "err", err)
	}
	for i, s := range sightings {
		intel := claims[s]
		if err != nil || !intel.Expires.After(s.At) || intel.Expires.After(findings[i].Intel.Expires) {
			// Keep the alert if the first claim cannot be saved or would
			// outlive the intel that still corroborates this sighting.
			findings[i].Observation = alert.Observation{}
			continue
		}
		findings[i].Intel = &intel
	}
}

var flatReputationIntelMu sync.Mutex

// The daemon holds the state directory lock. Serialize overlapping scans
// within the process for callers using the flat-file backend.
func pinFlatReputationIntel(dir string, claims map[store.ReputationSighting]admission.IntelRef, oldest time.Time) error {
	flatReputationIntelMu.Lock()
	defer flatReputationIntelMu.Unlock()

	path := filepath.Join(dir, "reputation_sightings.json")
	saved := make(map[string]admission.IntelRef)
	data, err := os.ReadFile(path) // #nosec G304 -- fixed name in the operator's state directory.
	if err == nil {
		if err = json.Unmarshal(data, &saved); err != nil {
			return err
		}
		if saved == nil {
			return errors.New("null reputation sightings")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	changed := false
	cutoff := store.TimeKey(oldest, 0)
	for k := range saved {
		if k < cutoff {
			delete(saved, k)
			changed = true
		}
	}
	for s, intel := range claims {
		k := s.Key()
		if first, ok := saved[k]; ok {
			claims[s] = first
		} else {
			saved[k] = intel
			changed = true
		}
	}
	if changed {
		return atomicio.AtomicWriteJSON(path, 0600, saved)
	}
	return nil
}

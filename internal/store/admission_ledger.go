package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

const (
	admissionMetaBucket       = "adm:meta"
	admissionEvidenceBucket   = "adm:evidence"
	admissionReportsBucket    = "adm:reports"
	admissionCandidatesBucket = "adm:candidates"
	admissionAttemptsBucket   = "adm:attempts"
	admissionQueueBucket      = "adm:queue"
	admissionQueueStateBucket = "adm:qstate"
	admissionChargesBucket    = "adm:charges"
	admissionHistoryBucket    = "adm:history"
	admissionRetireBucket     = "adm:retire"
	admissionRefsBucket       = "adm:evrefs"
	admissionRingsBucket      = "adm:rings"
	admissionOutboxBucket     = "adm:outbox"
	admissionWindowsBucket    = "adm:windows"
	admissionEpisodesBucket   = "adm:episodes"
	admissionIntentsBucket    = "adm:intents"
	admissionSchemaVersion    = 7
	// admissionSchemaLinked is the schema of a ledger holding a candidate
	// linked to the block that enforces it. The first linked candidate
	// writes it; older builds refuse it rather than misread the record.
	admissionSchemaLinked = 8
	// admissionSchemaShadow is the schema of a ledger holding a dry-run
	// ending or a candidate the panel's verdict allowed. Its first such
	// record writes it, with the same buckets.
	admissionSchemaShadow = 9
	// admissionSchemaDisabled is the schema of a ledger holding a candidate
	// refused because the configuration turned its response off.
	admissionSchemaDisabled = 10
	// admissionSchemaLive is the schema of a ledger whose live start ran:
	// its marker, and the state it carried over.
	admissionSchemaLive = 11
)

var (
	// admissionSchemaOneBuckets are the buckets of the schema 1 layout.
	// Schema 2 adds the queue buckets, schema 3 the charges bucket, schema
	// 4 the storage buckets, schema 5 the outbox and outcome buckets, schema
	// 6 the episode bucket and schema 7 the intent bucket.
	admissionSchemaOneBuckets   = []string{admissionMetaBucket, admissionEvidenceBucket, admissionReportsBucket, admissionCandidatesBucket, admissionAttemptsBucket}
	admissionQueueBuckets       = []string{admissionQueueBucket, admissionQueueStateBucket}
	admissionSchemaTwoBuckets   = append(append([]string(nil), admissionSchemaOneBuckets...), admissionQueueBuckets...)
	admissionSchemaThreeBuckets = append(append([]string(nil), admissionSchemaTwoBuckets...), admissionChargesBucket)
	admissionStorageBuckets     = []string{admissionHistoryBucket, admissionRetireBucket, admissionRefsBucket, admissionRingsBucket}
	admissionSchemaFourBuckets  = append(append([]string(nil), admissionSchemaThreeBuckets...), admissionStorageBuckets...)
	admissionOutboxBuckets      = []string{admissionOutboxBucket, admissionWindowsBucket}
	admissionSchemaFiveBuckets  = append(append([]string(nil), admissionSchemaFourBuckets...), admissionOutboxBuckets...)
	admissionSchemaSixBuckets   = append(append([]string(nil), admissionSchemaFiveBuckets...), admissionEpisodesBucket)
	admissionBuckets            = append(append([]string(nil), admissionSchemaSixBuckets...), admissionIntentsBucket)
	admissionSchemaKey          = []byte("schema")
	// admissionFeaturesKey holds the ledger's feature bits, eight bytes big
	// endian. Every build before it refuses an unknown meta key, so a bit
	// keeps a binary that predates its layout off the ledger without a
	// schema value.
	admissionFeaturesKey     = []byte("features")
	admissionClockKey        = []byte("clock")
	admissionClockPendingKey = []byte("clock_pending")
	admissionTrackerKey      = []byte("generations")
	admissionInventoryKey    = []byte("inventory")
	admissionAmbiguousKey    = []byte("ambiguous_domains")
)

// ErrAdmissionSchema reports admission buckets this build cannot read: an
// unknown schema, or data without a schema marker.
var ErrAdmissionSchema = errors.New("admission ledger schema is not supported")

// AdmissionLedger is the durable admission state, kept in the
// daemon's state database. The engine is its only owner: mutating calls
// serialize on one mutex and each runs in one write transaction, so an error
// leaves the ledger unchanged. Nothing constructs it in production yet.
type AdmissionLedger struct {
	db  *DB
	reg *admission.Registry

	mu  sync.Mutex
	now time.Time
	// Drain completion also publishes snapshots, bypassing the owner.
	// Keep the monotonic sample with the committed time for both paths.
	readAt time.Time
	// elapsed belongs to the same committed reading as now. Running work
	// can record its outcome even when damage prevents a later reading.
	elapsed time.Duration
	// current is set only by a reading this handle recorded. A reopened
	// handle, or one whose last reading was refused, keeps the stored
	// high-water mark but admits nothing new: after a restart that mark can
	// be hours old, and old evidence would read as fresh.
	current bool
	// degraded is set when the current reading was degraded: wall time alone
	// then cannot end an episode.
	degraded bool

	// reserved is set once this handle granted a reservation: Settle then
	// refuses, since it would end work this process still runs.
	reserved bool

	// live is set once the live start ran; guarded by mu.
	live bool

	// long is the rule verified blocks count strikes toward
	// (SetLongPolicy); guarded by mu.
	long admission.LongPolicy
	// netblock is the rule verified blocks are indexed for
	// (SetNetblockPolicy) and c2Listed names the addresses whose blocks it
	// never counts (SetC2Listed); nil lists none. Guarded by mu.
	netblock admission.NetblockPolicy
	c2Listed func(netip.Addr) bool

	// standing finds customer standing at a block's target (SetStanding);
	// nil withholds nothing. Guarded by mu.
	standing admission.StandingLookup
	// collateral names what a range would cut off with the attack
	// (SetCollateral); nil withholds nothing. Guarded by mu.
	collateral admission.CollateralLookup

	// set is the temporary set outside the ledger's effect records, as
	// the owner last read it (SetOccupants); nil leaves block work without
	// a slot budget. Guarded by mu.
	set *admission.SetOccupancy
	// imports are the known automatic imports the owner last read from the
	// firewall (SetImports), victims with no record of their own. Guarded
	// by mu.
	imports []admission.EvictionVictim
	// waiting are the scopes with work waiting for a set slot in each
	// partition at the last schedule cycle, which shares the set with them
	// until the next. Guarded by mu.
	waiting map[admission.Partition][]string
	// executed holds the reading each attempt this handle ran was executed
	// at, until its outcome: a verified block's episode ends from it, not
	// from a later reading a wall step moved. A restart turns a running
	// attempt unknown, so no verified outcome needs one it lost. Guarded
	// by mu.
	executed map[admission.ActionID]admission.EpisodeClock
	// missed holds the blocks the last firewall answer no longer held,
	// with the reading of that answer (ObserveHeld). Guarded by mu.
	missed map[admission.ActionID]time.Time
	// Two answered checks per batch let the tail progress even when
	// the configured capacity exceeds one engine call. Guarded by mu.
	heldAfter []byte
	heldPass  bool
	// retireAfter continues bounded history sweeps past retained episodes.
	// Published only after a successful tick; guarded by mu.
	retireAfter []byte

	// revalidated is set once this handle has checked every queued
	// candidate at a current reading. A reopened ledger cannot know what
	// changed while it was closed, so its first schedule checks them all.
	revalidated bool

	inv atomic.Pointer[ledgerInventory]

	// lifetime is the configured lifetime of a candidate that selects
	// none; nil while the owner has installed no lookup. Guarded by mu.
	lifetime func(admission.Candidate) time.Duration
	// requested dates replacements without changing the stored candidate.
	// An original request starts at FirstQueued. Guarded by mu.
	requested map[admission.CandidateID]time.Time

	// previewsEnd is set while observe previews do not answer their
	// episodes: a forecasting owner sets it.
	previewsEnd atomic.Bool

	// held is the recovery hold: how many intents name each target key.
	// Every intent belongs to an unresolved attempt (opening proves it), so
	// a counted key is held. Opening derives it once; heldDelta collects a
	// write transaction's intent changes, applied only after it commits.
	// Both are guarded by mu.
	held      map[string]int
	heldDelta map[string]int

	// onRefused learns of each queued candidate a later check ends, with
	// the refusal, its cause and the ledger time it ended at, once the
	// ending commits; refused collects a write transaction's endings until
	// then. Both are guarded by mu.
	onRefused func(admission.Candidate, error, time.Time)
	refused   []refusedEnding

	// failBeforeCommit lets a test fail a write transaction after all of
	// its writes, to prove that nothing is published.
	failBeforeCommit func(op string) error
}

type ledgerInventory struct {
	inv       *admission.Inventory
	ambiguous int
}

func corruptRecord(err error) error {
	if errors.Is(err, admission.ErrCorruptRecord) {
		return err
	}
	return fmt.Errorf("%w: %v", admission.ErrCorruptRecord, err)
}

func refusal(r admission.Reason, detail string) error {
	return &admission.Error{Reason: r, Detail: detail}
}

// OpenAdmissionLedger opens the ledger on db, creating its buckets on first
// use and upgrading a schema 1 to 6 ledger in the same transaction. The
// registry must be sealed: the set of producers cannot change under a
// running ledger.
func OpenAdmissionLedger(db *DB, reg *admission.Registry) (*AdmissionLedger, error) {
	if db == nil || reg == nil || !reg.Sealed() {
		return nil, errors.New("admission ledger needs a database and a sealed producer registry")
	}
	l := &AdmissionLedger{db: db, reg: reg}
	published := ledgerInventory{}
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		present := func(names []string) (n int) {
			for _, name := range names {
				if tx.Bucket([]byte(name)) != nil {
					n++
				}
			}
			return n
		}
		if err := checkLedgerBuckets(tx); err != nil {
			return err
		}
		existing := present(admissionBuckets)
		if existing == 0 {
			for _, name := range admissionBuckets {
				if _, err := tx.CreateBucket([]byte(name)); err != nil {
					return err
				}
			}
			if err := initializeLedgerMeta(tx.Bucket([]byte(admissionMetaBucket))); err != nil {
				return err
			}
			if err := initializeQueueState(tx.Bucket([]byte(admissionQueueStateBucket))); err != nil {
				return err
			}
			if err := putCeilingState(tx, admission.CeilingState{Fill: true}); err != nil {
				return err
			}
			if err := putStorageState(tx, admission.NewStorageState()); err != nil {
				return err
			}
			if err := putFixedNotices(tx); err != nil {
				return err
			}
			if err := startEpisodeSequence(tx); err != nil {
				return err
			}
		} else {
			meta := tx.Bucket([]byte(admissionMetaBucket))
			if meta == nil {
				return admission.ErrCorruptRecord
			}
			switch schema := meta.Get(admissionSchemaKey); {
			case len(schema) == 1 && schema[0] == 1:
				if existing != len(admissionSchemaOneBuckets) || present(admissionSchemaOneBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaTwo(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaThree(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaFour(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaFive(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSix(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] == 2:
				if existing != len(admissionSchemaTwoBuckets) || present(admissionSchemaTwoBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaThree(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaFour(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaFive(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSix(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] == 3:
				if existing != len(admissionSchemaThreeBuckets) || present(admissionSchemaThreeBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaFour(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaFive(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSix(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] == 4:
				if existing != len(admissionSchemaFourBuckets) || present(admissionSchemaFourBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaFive(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSix(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] == 5:
				if existing != len(admissionSchemaFiveBuckets) || present(admissionSchemaFiveBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaSix(tx); err != nil {
					return err
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] == 6:
				if existing != len(admissionSchemaSixBuckets) || present(admissionSchemaSixBuckets) != existing {
					return admission.ErrCorruptRecord
				}
				if err := upgradeLedgerToSchemaSeven(tx); err != nil {
					return err
				}
			case len(schema) == 1 && schema[0] >= admissionSchemaVersion && schema[0] <= admissionSchemaNewest:
				if existing != len(admissionBuckets) {
					return admission.ErrCorruptRecord
				}
			default:
				return ErrAdmissionSchema
			}
		}
		var err error
		published, err = l.prove(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	l.inv.Store(&published)
	return l, nil
}

// prove checks every record of the ledger in tx against the others and
// takes the handle's fields from them.
func (l *AdmissionLedger) prove(tx *bolt.Tx) (ledgerInventory, error) {
	if err := validateStateKeys(tx); err != nil {
		return ledgerInventory{}, err
	}
	bits, featureErr := loadFeatures(tx)
	if featureErr != nil {
		return ledgerInventory{}, featureErr
	}
	if tx.Bucket([]byte(admissionLongBucket)) != nil && bits&featureLongBlocks == 0 {
		return ledgerInventory{}, admission.ErrCorruptRecord
	}
	if tx.Bucket([]byte(admissionNetblockBucket)) != nil && bits&featureNetblock == 0 {
		return ledgerInventory{}, admission.ErrCorruptRecord
	}
	_, live, liveErr := loadLiveStart(tx)
	if liveErr != nil {
		return ledgerInventory{}, liveErr
	}
	l.live = live
	if _, err := loadQueueState(tx); err != nil {
		return ledgerInventory{}, err
	}
	if _, err := loadQueueCounters(tx); err != nil {
		return ledgerInventory{}, err
	}
	if _, err := loadScheduleState(tx); err != nil {
		return ledgerInventory{}, err
	}
	if _, err := loadIngressState(tx); err != nil {
		return ledgerInventory{}, err
	}
	ceiling, ceilingErr := loadCeilingWithFeatures(tx, bits)
	if ceilingErr != nil {
		return ledgerInventory{}, ceilingErr
	}
	l.elapsed = ceiling.Elapsed
	if _, err := loadStorage(tx); err != nil {
		return ledgerInventory{}, err
	}
	if err := proveEpisodes(tx); err != nil {
		return ledgerInventory{}, err
	}
	if err := proveEffects(tx); err != nil {
		return ledgerInventory{}, err
	}
	held, err := proveIntents(tx)
	if err != nil {
		return ledgerInventory{}, err
	}
	l.held = held
	meta := tx.Bucket([]byte(admissionMetaBucket))
	c, err := loadLedgerClock(meta)
	if err != nil {
		return ledgerInventory{}, err
	}
	if err = proveOutcomes(tx, c.Now()); err != nil {
		return ledgerInventory{}, err
	}
	l.now = c.Now()
	if err = l.restoreBlockRequests(tx); err != nil {
		return ledgerInventory{}, err
	}
	return loadLedgerInventory(meta)
}

// raiseSchema records, in tx, that the ledger holds a record only schema n
// or later reads. It never lowers the marker: a later schema's records stay
// unreadable to builds that predate it.
func raiseSchema(tx *bolt.Tx, n byte) error {
	meta := tx.Bucket([]byte(admissionMetaBucket))
	schema := meta.Get(admissionSchemaKey)
	if len(schema) != 1 {
		return admission.ErrCorruptRecord
	}
	if schema[0] >= n {
		return nil
	}
	return meta.Put(admissionSchemaKey, []byte{n})
}

// checkLedgerBuckets rejects data outside the schemas this build knows.
// Upgrades check the required buckets of their source schema separately.
func checkLedgerBuckets(tx *bolt.Tx) error {
	return tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
		if strings.HasPrefix(string(name), "adm:") && !slices.Contains(admissionBuckets, string(name)) && string(name) != admissionEffectsBucket && string(name) != admissionLongBucket && string(name) != admissionNetblockBucket {
			return admission.ErrCorruptRecord
		}
		return nil
	})
}

func initializeLedgerMeta(meta *bolt.Bucket) error {
	inv, err := admission.NewInventory(nil, nil)
	if err != nil {
		return err
	}
	snapshot, err := inv.MarshalBinary()
	if err != nil {
		return err
	}
	tracker, err := admission.NewGenerations().MarshalBinary()
	if err != nil {
		return err
	}
	for _, entry := range []struct{ key, value []byte }{
		{admissionSchemaKey, []byte{admissionSchemaVersion}},
		{admissionClockPendingKey, []byte{1}},
		{admissionTrackerKey, tracker},
		{admissionInventoryKey, snapshot},
		{admissionAmbiguousKey, []byte("0")},
	} {
		if err := meta.Put(entry.key, entry.value); err != nil {
			return err
		}
	}
	return nil
}

// A separate marker distinguishes a fresh clock from a lost checkpoint.
// The first tick removes it in the same transaction that writes the clock.
func loadLedgerClock(meta *bolt.Bucket) (admission.Clock, error) {
	raw, pending := meta.Get(admissionClockKey), meta.Get(admissionClockPendingKey)
	if raw == nil && len(pending) == 1 && pending[0] == 1 {
		return admission.Clock{}, nil
	}
	if raw == nil || pending != nil {
		return admission.Clock{}, admission.ErrCorruptRecord
	}
	return admission.UnmarshalClock(raw)
}

func loadLedgerTracker(meta *bolt.Bucket) (*admission.Generations, error) {
	g := admission.NewGenerations()
	if err := g.UnmarshalBinary(meta.Get(admissionTrackerKey)); err != nil {
		return nil, corruptRecord(err)
	}
	return g, nil
}

func loadLedgerInventory(meta *bolt.Bucket) (ledgerInventory, error) {
	raw := meta.Get(admissionInventoryKey)
	inv, err := admission.UnmarshalInventory(raw)
	if err != nil {
		return ledgerInventory{}, err
	}
	g, err := loadLedgerTracker(meta)
	if err != nil {
		return ledgerInventory{}, err
	}
	if !inv.MatchesGenerations(g) {
		return ledgerInventory{}, admission.ErrCorruptRecord
	}
	amb := string(meta.Get(admissionAmbiguousKey))
	n, err := strconv.Atoi(amb)
	if err != nil || n < 0 || strconv.Itoa(n) != amb {
		return ledgerInventory{}, admission.ErrCorruptRecord
	}
	return ledgerInventory{inv: inv, ambiguous: n}, nil
}

func (l *AdmissionLedger) update(op string, fn func(tx *bolt.Tx) error) error {
	l.heldDelta, l.refused = map[string]int{}, nil
	defer func() { l.heldDelta, l.refused = nil, nil }()
	if err := l.db.bolt.Update(func(tx *bolt.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if l.failBeforeCommit != nil {
			return l.failBeforeCommit(op)
		}
		return nil
	}); err != nil {
		return err
	}
	for key, n := range l.heldDelta {
		if l.held[key] += n; l.held[key] <= 0 {
			delete(l.held, key)
		}
	}
	if l.onRefused != nil {
		for _, r := range l.refused {
			l.onRefused(r.c, r.err, r.at)
		}
	}
	return nil
}

// refusedEnding is a queued candidate a check ended, why, and when.
type refusedEnding struct {
	c   admission.Candidate
	err error
	at  time.Time
}

// ObserveRefusals registers fn to learn of each queued candidate a later
// check refuses (revalidation, an inventory refresh, a configuration
// opt-out, the recheck of a schedule or preview pick) or that loses its
// queue position, with the refusal, its cause and the ledger time it ended
// at, after the ending commits. fn runs under the ledger lock and must not
// call it.
func (l *AdmissionLedger) ObserveRefusals(fn func(admission.Candidate, error, time.Time)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onRefused = fn
}

// Tick records a clock reading. The high-water mark it persists is the only
// time the other calls use. The same transaction meters the ceiling and the
// history allowances, retires history at its target and drops the outcome
// buckets that have left their windows, so a crash can neither lose nor
// repeat the elapsed time it credits.
func (l *AdmissionLedger) Tick(r admission.ClockReading) (admission.ClockTick, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var tick admission.ClockTick
	var elapsed time.Duration
	var retireAfter []byte
	err := l.update("tick", func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(admissionMetaBucket))
		c, err := loadLedgerClock(meta)
		if err != nil {
			return err
		}
		next, t, err := c.Advance(r)
		if err != nil {
			return err
		}
		data, err := next.MarshalBinary()
		if err != nil {
			return err
		}
		tick = t
		if err = meta.Delete(admissionClockPendingKey); err != nil {
			return err
		}
		if err = meta.Put(admissionClockKey, data); err != nil {
			return err
		}
		if elapsed, err = meterCeiling(tx, t); err != nil {
			return err
		}
		if err = pruneOutcomes(tx, t.Now); err != nil {
			return err
		}
		if err = sweepEffects(tx, t); err != nil {
			return err
		}
		if t.NewBoot {
			if err = rebootEpisodes(tx, admission.EpisodeClock{Now: t.Now, Elapsed: elapsed}); err != nil {
				return err
			}
		}
		retireAfter, err = l.meterStorage(tx, t)
		return err
	})
	if err != nil {
		l.current = false
		return admission.ClockTick{}, err
	}
	l.now, l.readAt = tick.Now, r.ReadAt
	l.elapsed, l.current, l.degraded = elapsed, true, tick.Degraded
	l.retireAfter = retireAfter
	return tick, nil
}

// clock is the admission time for calls that admit or dispatch work. It
// needs a reading recorded through this handle.
func (l *AdmissionLedger) clock() (time.Time, error) {
	if !l.current {
		return time.Time{}, refusal(admission.ReasonEngineUnavailable, "admission clock has no current reading")
	}
	return l.now, nil
}

// recordedClock is the stored high-water mark. It is enough to record the
// outcome of work that is already running.
func (l *AdmissionLedger) recordedClock() (time.Time, error) {
	if l.now.IsZero() {
		return time.Time{}, refusal(admission.ReasonEngineUnavailable, "admission clock has no reading")
	}
	return l.now, nil
}

// RefreshInventory folds one complete observation into the persisted
// generation tracker and publishes the new inventory only after the
// transaction commits. A failed read or transaction keeps the old one.
func (l *AdmissionLedger) RefreshInventory(obs admission.InventoryObservation) error {
	if obs.AmbiguousDomains < 0 {
		return refusal(admission.ReasonInvalid, "ambiguous domain count is negative")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var next ledgerInventory
	err := l.update("inventory", func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(admissionMetaBucket))
		if _, err := loadLedgerInventory(meta); err != nil {
			return err
		}
		g, err := loadLedgerTracker(meta)
		if err != nil {
			return err
		}
		gens, err := g.Observe(obs.Accounts, obs.Incarnations)
		if err != nil {
			return refusal(admission.ReasonInvalid, "inventory observation is malformed")
		}
		inv, err := admission.NewInventory(gens, obs.Domains)
		if err != nil {
			return refusal(admission.ReasonInvalid, "inventory observation is malformed")
		}
		tracker, err := g.MarshalBinary()
		if err != nil {
			return err
		}
		snapshot, err := inv.MarshalBinary()
		if err != nil {
			return err
		}
		if err = meta.Put(admissionTrackerKey, tracker); err != nil {
			return err
		}
		if err = meta.Put(admissionInventoryKey, snapshot); err != nil {
			return err
		}
		next = ledgerInventory{inv: inv, ambiguous: obs.AmbiguousDomains}
		if err = meta.Put(admissionAmbiguousKey, strconv.AppendInt(nil, int64(obs.AmbiguousDomains), 10)); err != nil {
			return err
		}
		// Queued candidates whose roots name an account that is no longer
		// current end with the inventory change that retired it.
		q, err := openQueueWith(tx, l.reg, inv, l.now)
		if err != nil {
			return err
		}
		q.refused, q.requested = &l.refused, l.requested
		if err = q.checkOwners(); err != nil {
			return err
		}
		return q.flush()
	})
	if err != nil {
		return err
	}
	l.inv.Store(&next)
	return nil
}

// Inventory is the last committed inventory.
func (l *AdmissionLedger) Inventory() *admission.Inventory { return l.inv.Load().inv }

// AmbiguousDomains is the count from the last committed observation.
func (l *AdmissionLedger) AmbiguousDomains() int { return l.inv.Load().ambiguous }

// Ledger features. featureLive marks a ledger whose live start ran: a
// build that predates execution must not open it. featurePreview marks a
// stored preview stamp, which an older build would drop on re-encode.
// featureDrain marks an attempt retired before its expiry, which an older
// build would read as corrupt. featureLongBlocks marks the long-block
// records' bucket, which an older build refuses as unknown. featureCentral
// tells older builds the ledger has stored a central-only block.
// featureCustomerStanding tells them it has stored a block withheld for
// customer standing, a reason they would read as corrupt. featureRanges
// marks a stored range intent or effect record, whose prefix target an
// older build would read as a corrupt effect, or a range withheld on its
// last attempt, which it would read as a corrupt candidate.
// featureRangeReplace marks an address block's record a verified range
// replaced, which an older build would read as corrupt. featureNetblock
// marks the netblock index's bucket, which an older build refuses as
// unknown. featureRangeShare marks a charge that names its source range,
// or work waiting for a range's share, which an older build would read as
// corrupt. featurePreviewClaim marks a central block only local previews
// claimed, whose mark an older build would read as corrupt.
// featureCustomerExpiry marks a customer lifetime recorded on a candidate.
// Older readers require every attempt to have the same expiry.
const (
	featureLive             uint64 = 1 << 0
	featurePreview          uint64 = 1 << 1
	featureDrain            uint64 = 1 << 2
	featureLongBlocks       uint64 = 1 << 3
	featureCentral          uint64 = 1 << 4
	featureCustomerStanding uint64 = 1 << 5
	featureRanges           uint64 = 1 << 6
	featureRangeReplace     uint64 = 1 << 7
	featureNetblock         uint64 = 1 << 8
	featureRangeShare       uint64 = 1 << 9
	featurePreviewClaim     uint64 = 1 << 10
	featureCustomerExpiry   uint64 = 1 << 11
	knownFeatures                  = featureLive | featurePreview | featureDrain | featureLongBlocks | featureCentral | featureCustomerStanding | featureRanges | featureRangeReplace | featureNetblock | featureRangeShare | featurePreviewClaim | featureCustomerExpiry
)

// loadFeatures reads the feature bits, zero when none are recorded. A bit
// this binary does not know means a newer layout.
func loadFeatures(tx *bolt.Tx) (uint64, error) {
	raw := tx.Bucket([]byte(admissionMetaBucket)).Get(admissionFeaturesKey)
	if raw == nil {
		return 0, nil
	}
	if len(raw) != 8 {
		return 0, admission.ErrCorruptRecord
	}
	bits := binary.BigEndian.Uint64(raw)
	if bits&^knownFeatures != 0 {
		return 0, ErrAdmissionSchema
	}
	return bits, nil
}

// addFeature records bit beside the features already set.
func addFeature(tx *bolt.Tx, bit uint64) error {
	bits, err := loadFeatures(tx)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionMetaBucket)).Put(admissionFeaturesKey, binary.BigEndian.AppendUint64(nil, bits|bit))
}

// validateStateKeys refuses state from a layout this binary does not know.
// Record decoders separately prove the required values and missing rows.
func validateStateKeys(tx *bolt.Tx) error {
	for _, state := range []struct {
		name string
		keys [][]byte
	}{
		{admissionMetaBucket, [][]byte{admissionSchemaKey, admissionClockKey, admissionClockPendingKey, admissionTrackerKey, admissionInventoryKey, admissionAmbiguousKey, admissionFeaturesKey}},
		{admissionQueueStateBucket, [][]byte{queueStateKey, queueCountersKey, scheduleStateKey, ingressStateKey, ceilingStateKey, storageStateKey, episodeStateKey, liveStartKey, effectTallyKey}},
	} {
		b := tx.Bucket([]byte(state.name))
		if b == nil {
			continue
		}
		if err := b.ForEach(func(k, v []byte) error {
			if v == nil || !slices.ContainsFunc(state.keys, func(key []byte) bool { return string(key) == string(k) }) {
				return admission.ErrCorruptRecord
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

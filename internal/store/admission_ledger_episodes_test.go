package store

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// dropEpisodes removes the schema 6 episode bucket and sequence, and the
// schema 7 intents.
func dropEpisodes(tx *bolt.Tx) error {
	if err := dropIntents(tx); err != nil {
		return err
	}
	if tx.Bucket([]byte(admissionEpisodesBucket)) != nil {
		if err := tx.DeleteBucket([]byte(admissionEpisodesBucket)); err != nil {
			return err
		}
	}
	return tx.Bucket([]byte(admissionQueueStateBucket)).Delete(episodeStateKey)
}

// schemaFive rewrites the fixture's database into the schema 5 layout: the
// same records without episodes.
func (f *ledgerFixture) schemaFive() {
	f.t.Helper()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		if err := dropEpisodes(tx); err != nil {
			return err
		}
		return tx.Bucket([]byte(admissionMetaBucket)).Put(admissionSchemaKey, []byte{5})
	}); err != nil {
		f.t.Fatal(err)
	}
}

func episodeSequenceIn(t *testing.T, db *DB) admission.EpisodeSequence {
	t.Helper()
	var s admission.EpisodeSequence
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		s, err = loadEpisodeSequence(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// A new ledger starts with no episodes and a sequence of its own: two
// ledgers never share a nonce, so their episode IDs never meet.
func TestAdmissionLedgerStartsItsOwnEpisodeSequence(t *testing.T) {
	a, b := newLedgerFixture(t), newLedgerFixture(t)
	sa, sb := episodeSequenceIn(t, a.db), episodeSequenceIn(t, b.db)
	if sa.Nonce == ([16]byte{}) || sa.Nonce == sb.Nonce || sa.Next != 0 || sb.Next != 0 {
		t.Fatalf("sequences = %+v, %+v", sa, sb)
	}
	if err := a.db.bolt.View(func(tx *bolt.Tx) error {
		if n := tx.Bucket([]byte(admissionEpisodesBucket)).Stats().KeyN; n != 0 {
			t.Errorf("a new ledger holds %d episodes", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A schema 5 ledger is upgraded once, in the opening transaction: every
// schema 5 record stays byte for byte, and the ledger gains an empty
// episode bucket and its sequence. Candidates queued before keep their
// episodes; no episode row is invented for them. Opening again changes
// nothing.
func TestAdmissionLedgerUpgradesSchemaFive(t *testing.T) {
	f := newLedgerFixture(t)
	f.queued()
	f.schemaFive()
	before := dbSnapshot(t, f.db)
	db := f.copyDatabase()
	if _, err := OpenAdmissionLedger(db, f.reg); err != nil {
		t.Fatal(err)
	}
	after := dbSnapshot(t, db)
	schemaKey := admissionMetaBucket + ":" + string(admissionSchemaKey)
	for k, v := range before {
		if after[k] != v && k != schemaKey {
			t.Fatalf("upgrade changed schema 5 record %s", k)
		}
	}
	if after[schemaKey] != string([]byte{admissionSchemaVersion}) {
		t.Fatalf("upgraded schema = %q", after[schemaKey])
	}
	if s := episodeSequenceIn(t, db); s.Nonce == ([16]byte{}) || s.Next != 0 {
		t.Fatalf("upgraded sequence = %+v", s)
	}
	if _, err := OpenAdmissionLedger(db, f.reg); err != nil {
		t.Fatal(err)
	}
	if again := dbSnapshot(t, db); !reflect.DeepEqual(again, after) {
		t.Fatal("a second open changed the upgraded ledger")
	}
}

// Schema 5 history paid for candidates and attempts, but no episode rows.
// Reserved, verified and unresolved histories keep their charges at upgrade.
func TestAdmissionLedgerUpgradesSchemaFiveHistory(t *testing.T) {
	f := newLedgerFixture(t)
	m := f.mixed()
	f.nextGeneration()
	retry := f.queued()
	_, a, _, err := f.l.Reserve(retry, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
		t.Fatal(err)
	}
	f.schemaFive()
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
		s, txErr := loadStorageState(tx)
		if txErr != nil {
			return txErr
		}
		if txErr = tx.Bucket([]byte(admissionHistoryBucket)).ForEach(func(k, v []byte) error {
			h, decodeErr := admission.UnmarshalHistoryEntry(v)
			if decodeErr != nil {
				return decodeErr
			}
			if h.General >= admission.MaxEpisodeBytes {
				h.General -= admission.MaxEpisodeBytes
				if !h.Pinned {
					s.General.Used -= admission.MaxEpisodeBytes
				}
			} else {
				h.Reserved -= admission.MaxEpisodeBytes
				if !h.Pinned {
					s.Reserved.Used -= admission.MaxEpisodeBytes
				}
			}
			if h.Pinned {
				s.Recovery -= admission.MaxEpisodeBytes
			}
			return putLegacyHistory(tx, admission.CandidateID(k), h)
		}); txErr != nil {
			return txErr
		}
		return putStorageState(tx, s)
	}); err != nil {
		t.Fatal(err)
	}
	before := dbSnapshot(t, f.db)
	db := f.copyDatabase()
	l, err := OpenAdmissionLedger(db, f.reg)
	if err != nil {
		t.Fatalf("valid schema 5 history refused upgrade: %v", err)
	}
	after := dbSnapshot(t, db)
	schemaKey := admissionMetaBucket + ":" + string(admissionSchemaKey)
	// The schema 7 step holds the unresolved outcome's intent in the
	// reserve; every other record stays.
	storageKey := admissionQueueStateBucket + ":" + string(storageStateKey)
	for k, v := range before {
		if k != schemaKey && k != storageKey && after[k] != v {
			t.Fatalf("upgrade changed schema 5 history record %s", k)
		}
	}
	wantStorage, err := admission.UnmarshalStorageState([]byte(before[storageKey]))
	if err != nil {
		t.Fatal(err)
	}
	wantStorage.Recovery += admission.MaxIntentBytes
	// The unknown outcome also holds the slot of the row that retires it.
	wantStorage.AuditSlots++
	if got, storageErr := l.Storage(); storageErr != nil || got != wantStorage {
		t.Fatalf("upgraded storage = %+v, %v; want %+v", got, storageErr, wantStorage)
	}
	if _, err = OpenAdmissionLedger(db, f.reg); err != nil {
		t.Fatalf("reopen after upgrading history: %v", err)
	}
	if !reflect.DeepEqual(after, dbSnapshot(t, db)) {
		t.Fatal("reopen changed upgraded history")
	}
	f.l, f.db = l, db
	f.tickAt(f.wall.Add(admission.RetryBackoff(1)))
	h, _ := f.historyEntry(retry)
	used := f.storageState().General.Used
	if _, _, _, err = f.l.Reserve(retry, admission.LaneGeneral, time.Time{}); err != nil {
		t.Fatalf("legacy retry: %v", err)
	}
	if next, _ := f.historyEntry(retry); next.LegacyCost || next.Charged() != h.Charged()+admission.MaxEpisodeBytes || f.storageState().General.Used != used+admission.MaxEpisodeBytes {
		t.Fatalf("retry did not pay the new charge contract: %+v -> %+v", h, next)
	}
	if err = db.bolt.Update(func(tx *bolt.Tx) error {
		damaged, _, txErr := loadHistoryEntry(tx, m.reserved)
		if txErr != nil {
			return txErr
		}
		damaged.General--
		if txErr = putHistoryEntry(tx, m.reserved, damaged); txErr != nil {
			return txErr
		}
		return adjustStorage(tx, func(s *admission.StorageState) { s.General.Used-- })
	}); err != nil {
		t.Fatal(err)
	}
	before = dbSnapshot(t, db)
	if _, err = OpenAdmissionLedger(db, f.reg); !isCorrupt(err) {
		t.Fatalf("undercharged legacy history was accepted: %v", err)
	}
	if !reflect.DeepEqual(before, dbSnapshot(t, db)) {
		t.Fatal("refused legacy proof changed the ledger")
	}
}

func putLegacyHistory(tx *bolt.Tx, id admission.CandidateID, h admission.HistoryEntry) error {
	raw, err := h.MarshalBinary()
	if err != nil {
		return err
	}
	body := bytes.Replace(raw[:len(raw)-8], []byte(`"v":2`), []byte(`"v":1`), 1)
	sum := sha256.Sum256(body)
	return tx.Bucket([]byte(admissionHistoryBucket)).Put([]byte(id), append(body, sum[:8]...))
}

func TestAdmissionLedgerLegacyHistoryWithAnEpisodePaysForTheRow(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	id := f.arrive(f.arrival(evidenceSpec{}))[0].Candidate
	if _, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h, _ := f.historyEntry(id)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putLegacyHistory(tx, id, h) }); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("fully charged version 1 episode history: %v", err)
	}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		h.General -= admission.MaxEpisodeBytes
		if err := putLegacyHistory(tx, id, h); err != nil {
			return err
		}
		return adjustStorage(tx, func(s *admission.StorageState) { s.General.Used -= admission.MaxEpisodeBytes })
	}); err != nil {
		t.Fatal(err)
	}
	before := dbSnapshot(t, f.db)
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("episode row without its history charge: %v", err)
	}
	if !reflect.DeepEqual(before, dbSnapshot(t, f.db)) {
		t.Fatal("refused episode charge proof changed the ledger")
	}
}

// A nonce read failure rolls back the entire upgrade chain, including
// earlier buckets and schema writes. Retrying upgrades the intact copy.
func TestAdmissionLedgerEpisodeUpgradeRollsBack(t *testing.T) {
	for name, downgrade := range map[string]func(*ledgerFixture){
		"1": (*ledgerFixture).schemaOne, "2": (*ledgerFixture).schemaTwo,
		"3": (*ledgerFixture).schemaThree, "4": (*ledgerFixture).schemaFour,
		"5": (*ledgerFixture).schemaFive,
	} {
		t.Run(name, func(t *testing.T) {
			f := newLedgerFixture(t)
			f.queued()
			downgrade(f)
			before := dbSnapshot(t, f.db)
			prev := episodeNonce
			t.Cleanup(func() { episodeNonce = prev })
			episodeNonce = strings.NewReader("short")
			if _, err := OpenAdmissionLedger(f.db, f.reg); err == nil {
				t.Fatal("a failed nonce read completed an upgrade")
			}
			if !reflect.DeepEqual(before, dbSnapshot(t, f.db)) {
				t.Fatal("a failed upgrade changed the original ledger")
			}
			episodeNonce = prev
			if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
				t.Fatalf("retry after failed upgrade: %v", err)
			}
		})
	}
}

func putEpisodeRow(tx *bolt.Tx, key string, e admission.Episode) error {
	data, err := e.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionEpisodesBucket)).Put([]byte(key), data)
}

// episodeOf is the row that names id as the latest of its kind.
func (f *ledgerFixture) episodeOf(id admission.CandidateID) admission.Episode {
	f.t.Helper()
	c, err := f.l.Candidate(id)
	if err != nil {
		f.t.Fatal(err)
	}
	return admission.Episode{ID: c.Key.Episode, Last: f.wall, Lines: []admission.EpisodeLine{{Kind: c.Key.Kind, Generation: c.Key.Generation, Candidate: id, Observed: f.wall}}}
}

// Opening proves every episode row: it decodes under its target's key and
// each line names a stored candidate of that target, kind, episode and
// generation. A row naming nothing, or the wrong candidate, is damage.
func TestAdmissionLedgerRefusesDamagedEpisodes(t *testing.T) {
	const key = "ip:192.0.2.10"
	for name, damage := range map[string]func(f *ledgerFixture, e admission.Episode, tx *bolt.Tx) error{
		"undecodable row": func(_ *ledgerFixture, _ admission.Episode, tx *bolt.Tx) error {
			return tx.Bucket([]byte(admissionEpisodesBucket)).Put([]byte(key), []byte("{}"))
		},
		"key that is not a target": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			return putEpisodeRow(tx, "192.0.2.10", e)
		},
		"non-canonical key of the target": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			return putEpisodeRow(tx, "ip:::ffff:192.0.2.10", e)
		},
		"key of another target": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			return putEpisodeRow(tx, "ip:192.0.2.11", e)
		},
		"line naming a missing candidate": func(f *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			e.Lines[0].Candidate = "cand_" + "ffffffffffffffffffffffffffffffff"
			return putEpisodeRow(tx, key, e)
		},
		"line of another generation": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			e.Lines[0].Generation++
			return putEpisodeRow(tx, key, e)
		},
		"line of another kind": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			e.Lines[0].Kind = admission.KindPromote
			return putEpisodeRow(tx, key, e)
		},
		"row of another episode": func(_ *ledgerFixture, e admission.Episode, tx *bolt.Tx) error {
			e.ID[15] ^= 0xff
			return putEpisodeRow(tx, key, e)
		},
		"missing sequence": func(_ *ledgerFixture, _ admission.Episode, tx *bolt.Tx) error {
			return tx.Bucket([]byte(admissionQueueStateBucket)).Delete(episodeStateKey)
		},
		"damaged sequence": func(_ *ledgerFixture, _ admission.Episode, tx *bolt.Tx) error {
			return tx.Bucket([]byte(admissionQueueStateBucket)).Put(episodeStateKey, []byte("{}"))
		},
		"schema 5 with the episode bucket": func(_ *ledgerFixture, _ admission.Episode, tx *bolt.Tx) error {
			return tx.Bucket([]byte(admissionMetaBucket)).Put(admissionSchemaKey, []byte{5})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLedgerFixture(t)
			id := f.queued()
			e := f.episodeOf(id)
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putEpisodeRow(tx, key, e) }); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
				t.Fatalf("the intact row: %v", err)
			}
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				if err := tx.Bucket([]byte(admissionEpisodesBucket)).Delete([]byte(key)); err != nil {
					return err
				}
				return damage(f, e, tx)
			}); err != nil {
				t.Fatal(err)
			}
			before := dbSnapshot(t, f.db)
			if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
				t.Fatalf("err = %v, want a corrupt record", err)
			}
			if !reflect.DeepEqual(before, dbSnapshot(t, f.db)) {
				t.Fatal("a refused open changed the ledger")
			}
		})
	}
}

// arrive persists one group of arrivals and returns their results.
func (f *ledgerFixture) arrive(arrivals ...admission.Arrival) []admission.ArrivalResult {
	f.t.Helper()
	out, _, err := f.l.EnqueueGroup(arrivals, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *ledgerFixture) candidateOf(id admission.CandidateID) admission.Candidate {
	f.t.Helper()
	c, err := f.l.Candidate(id)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *ledgerFixture) episodeAt(addr string) (admission.Episode, bool) {
	f.t.Helper()
	var e admission.Episode
	var found bool
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		e, found, err = loadEpisode(tx, f.target(addr).Key())
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return e, found
}

// refusals counts the refused arrivals of reason, whatever their tier.
func (f *ledgerFixture) refusals(reason admission.Reason) uint64 {
	f.t.Helper()
	var n uint64
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		q, err := loadQueueCounters(tx)
		for _, row := range q.Rows() {
			if row.Key.Event == admission.EventRefused && row.Key.Reason == reason {
				n += row.N
			}
		}
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// The ledger, not the caller, assigns each arrival its episode and
// generation: a target's first observation opens an episode,
// later ones coalesce into its queued candidate, and another target has
// its own. Arrivals for one target in one group share the candidate.
func TestAdmissionLedgerAssignsEpisodesToArrivals(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1", age: 10 * time.Minute}))[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("first arrival = %+v", first)
	}
	c := f.candidateOf(first.Candidate)
	if c.Key.Episode.IsZero() || c.Key.Generation != 1 {
		t.Fatalf("first candidate key = %+v", c.Key)
	}
	// The quiet hour runs from the observation on the wall and from the
	// placing reading on elapsed time.
	elapsed := f.ceilingState().Elapsed
	want := admission.Episode{ID: c.Key.Episode, Last: ledgerT0.Add(-10 * time.Minute), EndElapsed: elapsed + admission.EpisodeQuiet, Lines: []admission.EpisodeLine{{Kind: admission.KindBlockIP, Generation: 1, Candidate: first.Candidate, Observed: ledgerT0.Add(-10 * time.Minute)}}}
	if row, ok := f.episodeAt("192.0.2.10"); !ok || !reflect.DeepEqual(row, want) {
		t.Fatalf("episode row = %+v %v, want %+v", row, ok, want)
	}
	again := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if again.Err != nil || again.Created || again.Candidate != first.Candidate {
		t.Fatalf("a later observation must coalesce: %+v", again)
	}
	want.Last, want.Lines[0].Observed, want.EndElapsed = ledgerT0, ledgerT0, elapsed+admission.EpisodeQuiet
	if row, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(row, want) {
		t.Fatalf("after the later observation = %+v", row)
	}
	other := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=3"}))[0]
	if other.Err != nil || !other.Created || f.candidateOf(other.Candidate).Key.Episode == c.Key.Episode {
		t.Fatalf("another target = %+v", other)
	}
	group := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.12", cursor: "offset=4"}), f.arrival(evidenceSpec{target: "192.0.2.12", cursor: "offset=5"}))
	if group[0].Err != nil || group[1].Err != nil || !group[0].Created || group[1].Created || group[0].Candidate != group[1].Candidate {
		t.Fatalf("one group, one target = %+v", group)
	}
}

// A caller never chooses an episode: an arrival that names one, or aims
// at another target than its evidence, is refused and counted, and opens
// nothing.
func TestAdmissionLedgerRefusesArrivalsNamingAnEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	prefix, err := admission.CanonicalPrefix("192.0.2.0/24", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*admission.CandidateRequest){
		"episode":    func(r *admission.CandidateRequest) { r.Episode[15] = 1 },
		"generation": func(r *admission.CandidateRequest) { r.Generation = 1 },
		// A scan root never widens to the prefix that covers it: only a
		// range entry may act on one.
		"prefix": func(r *admission.CandidateRequest) { r.Kind, r.Target = admission.KindBlockSubnet, prefix },
	} {
		a := f.arrival(evidenceSpec{cursor: name})
		edit(&a.Request)
		want := admission.ReasonInvalid
		if name == "prefix" {
			want = admission.ReasonAttribution
		}
		wantLedgerReason(t, name, f.arrive(a)[0].Err, want)
	}
	if _, ok := f.episodeAt("192.0.2.10"); ok {
		t.Fatal("a refused arrival opened an episode")
	}
	if n := f.refusals(admission.ReasonInvalid); n != 2 {
		t.Fatalf("refusals = %d", n)
	}
}

// Re-reporting an ended generation's old observation cannot start a new
// queue lifetime. Only a later qualifying observation advances it.
func TestAdmissionLedgerRepeatedObservationDoesNotAdvanceEpisodeGeneration(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	old := f.arrival(evidenceSpec{cursor: "offset=1", age: time.Minute})
	first := f.arrive(old)[0].Candidate
	if _, err := f.l.Terminate(first, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	before, _ := f.episodeAt("192.0.2.10")
	wantLedgerReason(t, "repeated root", f.arrive(old)[0].Err, admission.ReasonStale)
	if after, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(before, after) {
		t.Fatal("a repeated root changed the episode")
	}
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode != before.ID || c.Key.Generation != 2 {
		t.Fatalf("later root: %+v %+v", next, c.Key)
	}
}

// Assignment, sequence advancement and every arrival in a group roll back
// together when the transaction fails after its writes.
func TestAdmissionLedgerEpisodeAssignmentIsAtomic(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	before := dbSnapshot(t, f.db)
	f.failNext("group")
	arrivals := []admission.Arrival{f.arrival(evidenceSpec{cursor: "offset=1"}), f.arrival(evidenceSpec{cursor: "offset=2"})}
	if got, revision, err := f.l.EnqueueGroup(arrivals, nil); err == nil || got != nil || revision != 0 {
		t.Fatalf("failed group: %+v %d %v", got, revision, err)
	}
	if !reflect.DeepEqual(before, dbSnapshot(t, f.db)) {
		t.Fatal("a failed group retained episode, sequence or candidate writes")
	}
	out := f.arrive(arrivals...)
	if !out[0].Created || out[1].Created || out[0].Err != nil || out[1].Err != nil || out[0].Candidate != out[1].Candidate || episodeSequenceIn(t, f.db).Next != 1 {
		t.Fatalf("retry did not commit exactly one episode: %+v", out)
	}
}

// Refusal paths must validate ownership and every supplied root even when
// a prior attempt answers the arrival without calling enqueueTx.
func TestAdmissionLedgerAnsweredEpisodeValidatesEveryRoot(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	if _, _, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	before, _ := f.episodeAt("192.0.2.10")
	retired := f.owner("alice")
	f.refresh([]string{"bob"}, nil)
	wantLedgerReason(t, "retired owner", f.arrive(f.arrival(evidenceSpec{cursor: "retired", owner: retired}))[0].Err, admission.ReasonStaleIdentity)
	bad := f.arrival(evidenceSpec{cursor: "unsupported"})
	bad.Request.Support = []admission.EvidenceID{f.published(evidenceSpec{target: "192.0.2.11", cursor: "wrong-target"})}
	wantLedgerReason(t, "wrong-target support", f.arrive(bad)[0].Err, admission.ReasonInvalid)
	if after, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(before, after) {
		t.Fatal("an invalid answered arrival changed the episode")
	}
}

// A row corrupted after open must not answer for another generation.
func TestAdmissionLedgerEpisodePlacementProvesItsLines(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))
	e, _ := f.episodeAt("192.0.2.10")
	e.Lines[0].Generation++
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putEpisodeRow(tx, "ip:192.0.2.10", e) }); err != nil {
		t.Fatal(err)
	}
	before := dbSnapshot(t, f.db)
	if out, revision, err := f.l.EnqueueGroup([]admission.Arrival{f.arrival(evidenceSpec{cursor: "offset=2"})}, nil); !isCorrupt(err) || out != nil || revision != 0 {
		t.Fatalf("damaged line was used: %+v %d %v", out, revision, err)
	}
	if !reflect.DeepEqual(before, dbSnapshot(t, f.db)) {
		t.Fatal("damaged placement wrote partial state")
	}
}

// A candidate that ended before any attempt leaves its episode open: a new
// observation queues the next generation.
func TestAdmissionLedgerQueuesTheNextGenerationAfterAnEndedLine(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(time.Second))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	c := f.candidateOf(next.Candidate)
	if next.Err != nil || !next.Created || c.Key.Episode != f.candidateOf(first.Candidate).Key.Episode || c.Key.Generation != 2 {
		t.Fatalf("next generation = %+v %+v", next, c.Key)
	}
	row, _ := f.episodeAt("192.0.2.10")
	if line, ok := row.Line(admission.KindBlockIP); !ok || line != (admission.EpisodeLine{Kind: admission.KindBlockIP, Generation: 2, Candidate: next.Candidate, Observed: f.wall}) {
		t.Fatalf("line = %+v", row.Lines)
	}
}

// Once the episode's candidate has an attempt, later observations queue
// nothing more: they are refused as an existing effect, raise no notice
// and still extend the episode.
func TestAdmissionLedgerAnswersAnAttemptedEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	critical := admission.SeverityCritical
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1", severity: critical}))[0]
	_, attempt, _, err := f.l.Reserve(first.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	f.tickAt(ledgerT0.Add(10 * time.Minute))
	in := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2", severity: critical}))[0]
	wantLedgerReason(t, "in flight", in.Err, admission.ReasonExistingEffect)
	if in.Candidate != first.Candidate {
		t.Fatalf("the refusal names %s, want the answering candidate", in.Candidate)
	}
	if row, _ := f.episodeAt("192.0.2.10"); !row.Last.Equal(ledgerT0.Add(10 * time.Minute)) {
		t.Fatalf("the refused observation must extend the episode: %+v", row)
	}
	if _, _, _, err = f.l.Execute(attempt.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(attempt.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	after := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3", severity: critical}))[0]
	wantLedgerReason(t, "unknown outcome", after.Err, admission.ReasonExistingEffect)
	for k := range f.notices() {
		if k.Reason == admission.ReasonExistingEffect {
			t.Fatalf("an existing effect raised notice %+v", k)
		}
	}
	if n := f.refusals(admission.ReasonExistingEffect); n != 2 {
		t.Fatalf("refusals = %d", n)
	}
}

// A live ledger only records a challenge; legacy routing sends it. A
// periodic scan repeats the same evidence while it is fresh, and that repeat
// is refused as stale. Nothing was withheld, so it is no Critical gap.
func TestAdmissionLedgerRepeatOfADryRunIsNoGap(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
		t.Fatal(err)
	}
	seen := f.arrival(evidenceSpec{cursor: "offset=1", severity: admission.SeverityCritical})
	seen.Request.Kind = admission.KindChallenge
	first := f.arrive(seen)[0]
	if first.Err != nil {
		t.Fatal(first.Err)
	}
	if _, _, err := f.l.EndDryRun(first.Candidate); err != nil {
		t.Fatal(err)
	}
	f.tickAt(ledgerT0.Add(10 * time.Minute))
	wantLedgerReason(t, "repeat", f.arrive(seen)[0].Err, admission.ReasonStale)
	if n := f.refusals(admission.ReasonStale); n != 1 {
		t.Fatalf("stale refusals = %d, want the repeat counted", n)
	}
	if gap := f.l.Status().Notices.LastCriticalGap; !gap.IsZero() {
		t.Fatalf("the repeat was reported as a gap at %v: %+v", gap, f.notices())
	}
	// Newer evidence is new work, as before.
	if next := f.arrive(func() admission.Arrival {
		a := f.arrival(evidenceSpec{cursor: "offset=2", severity: admission.SeverityCritical})
		a.Request.Kind = admission.KindChallenge
		return a
	}())[0]; next.Err != nil || !next.Created {
		t.Fatalf("newer evidence = %+v", next)
	}
}

// Every other stale refusal of Critical work stays a gap: a challenge that
// ended without its decision, and an executable block that repeats evidence
// a dry run consumed.
func TestAdmissionLedgerStaleArrivalStaysAGap(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind admission.Kind
		end  func(*ledgerFixture, admission.CandidateID) error
	}{
		{"withheld challenge", admission.KindChallenge, func(f *ledgerFixture, id admission.CandidateID) error {
			_, err := f.l.Terminate(id, admission.ReasonDisabled)
			return err
		}},
		{"block after a dry run", admission.KindBlockIP, func(f *ledgerFixture, id admission.CandidateID) error {
			_, _, err := f.l.EndDryRun(id)
			return err
		}},
	} {
		f := newLedgerFixture(t)
		f.begin()
		if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
			t.Fatal(err)
		}
		seen := f.arrival(evidenceSpec{cursor: "offset=1", severity: admission.SeverityCritical})
		seen.Request.Kind = tc.kind
		first := f.arrive(seen)[0]
		if first.Err != nil {
			t.Fatal(first.Err)
		}
		if err := tc.end(f, first.Candidate); err != nil {
			t.Fatal(err)
		}
		f.tickAt(ledgerT0.Add(10 * time.Minute))
		wantLedgerReason(t, tc.name, f.arrive(seen)[0].Err, admission.ReasonStale)
		key := admission.NoticeKey{Kind: admission.NoticeWithheld, Reason: admission.ReasonStale, Check: "ssh_brute", Effect: tc.kind.Effect()}
		if r := f.notices()[key]; r.Count != 1 {
			t.Fatalf("%s: notices = %+v", tc.name, f.notices())
		}
	}
}

func TestAdmissionLedgerExistingEpisodeDrainReport(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1", severity: admission.SeverityCritical}))[0].Candidate
	if _, _, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	in, err := admission.NewIngress(f.reg)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.l.QueueSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	in.Publish(snap)
	a := f.arrival(evidenceSpec{cursor: "offset=2", severity: admission.SeverityCritical})
	if err = in.Submit(admission.Submission{Kind: a.Request.Kind, Target: a.Request.Target, Evidence: a.Evidence}); err != nil {
		t.Fatal(err)
	}
	report, err := in.Drain(f.l, 1, f.requestFor)
	if err != nil || report != (admission.DrainReport{Refused: 1}) || in.Len() != 0 || f.refusals(admission.ReasonExistingEffect) != 1 {
		t.Fatalf("existing-effect drain: %+v %v, held %d", report, err, in.Len())
	}
	for key := range f.notices() {
		if key.Reason == admission.ReasonExistingEffect {
			t.Fatalf("existing effect raised a notice: %+v", key)
		}
	}
}

// An episode ends an hour after its last observation once nothing of it
// is queued: the next observation opens a new episode, and one older than
// that end belongs to the ended episode and is refused as stale. While its
// candidate waits, no quiet ends it.
func TestAdmissionLedgerOpensTheNextEpisodeAfterTheQuietHour(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	f.tickAt(ledgerT0.Add(admission.EpisodeQuiet + time.Minute))
	waiting := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if waiting.Err != nil || waiting.Candidate != first.Candidate {
		t.Fatalf("a queued candidate must keep its episode: %+v", waiting)
	}
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	end := ledgerT0.Add(2*admission.EpisodeQuiet + time.Minute)
	f.tickAt(end.Add(time.Minute))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	c := f.candidateOf(next.Candidate)
	if next.Err != nil || !next.Created || c.Key.Episode == episode || c.Key.Generation != 1 {
		t.Fatalf("after the quiet hour = %+v %+v", next, c.Key)
	}
	if row, _ := f.episodeAt("192.0.2.10"); !row.Previous.Equal(end) {
		t.Fatalf("previous end = %v, want %v", row.Previous, end)
	}
	late := f.arrive(f.arrival(evidenceSpec{cursor: "offset=4", age: 2 * time.Minute, severity: admission.SeverityCritical}))[0]
	wantLedgerReason(t, "observation of the ended episode", late.Err, admission.ReasonStale)
	key := admission.NoticeKey{Kind: admission.NoticeWithheld, Reason: admission.ReasonStale, Check: "ssh_brute", Effect: admission.EffectAddress}
	if n := f.refusals(admission.ReasonStale); n != 1 || f.notices()[key].Count != 1 {
		t.Fatalf("Critical earlier-episode refusal: count %d notices %+v", n, f.notices())
	}
}

// An arrival the queue refuses leaves the target's episode as it was: it
// opens no episode and does not extend one.
func TestAdmissionLedgerRefusedArrivalLeavesTheEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	alice := f.owner("alice")
	f.refresh([]string{"bob"}, nil)
	retired := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1", owner: alice}))[0]
	wantLedgerReason(t, "retired owner", retired.Err, admission.ReasonStaleIdentity)
	if row, ok := f.episodeAt("192.0.2.10"); ok {
		t.Fatalf("a refused arrival opened an episode: %+v", row)
	}
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2", age: time.Minute}))[0]
	before, _ := f.episodeAt("192.0.2.10")
	refused := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3", owner: alice}))[0]
	wantLedgerReason(t, "retired owner joining", refused.Err, admission.ReasonStaleIdentity)
	if after, _ := f.episodeAt("192.0.2.10"); first.Err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("a refused arrival changed the episode: %+v -> %+v", before, after)
	}
}

// Queue overflow cannot publish a new episode or advance an existing
// ended generation. The same group may still coalesce an accepted target.
func TestAdmissionLedgerQueueRefusalLeavesEpisodeRows(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	if _, err := f.l.Terminate(first, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	before, _ := f.episodeAt("192.0.2.10")
	filled := f.fill(admission.PartitionGeneral.DurableCapacity(), evidenceSpec{})
	sequence := episodeSequenceIn(t, f.db)
	f.tickAt(f.wall.Add(time.Second))
	out := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}), f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=3"}))
	for _, r := range out {
		wantLedgerReason(t, "full queue", r.Err, admission.ReasonQueueOverflow)
		if r.Created {
			t.Fatal("a refused arrival reported a created candidate")
		}
	}
	if after, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(before, after) {
		t.Fatal("queue refusal changed an existing episode")
	}
	if _, exists := f.episodeAt("192.0.2.11"); exists {
		t.Fatal("queue refusal stored a new episode")
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("refusal left an unprovable row: %v", err)
	}
	if got := episodeSequenceIn(t, f.db); got.Nonce != sequence.Nonce || got.Next != sequence.Next+1 {
		t.Fatalf("the refused new episode did not consume its identity: %+v -> %+v", sequence, got)
	}
	if _, err := f.l.Terminate(filled[0], admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenAdmissionLedger(f.db, f.reg)
	if err != nil {
		t.Fatal(err)
	}
	f.l = reopened
	f.tickAt(f.wall.Add(time.Second))
	next := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=4"}))[0]
	if next.Err != nil || !next.Created || next.Candidate == out[1].Candidate {
		t.Fatalf("reopen reused a refused episode's candidate ID: %+v", next)
	}
}

// Evidence too old to justify a response is no qualifying observation: it
// is refused as stale and leaves the episode as it was, even while the
// episode's attempt is in flight.
func TestAdmissionLedgerStaleObservationLeavesTheEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	if _, _, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.tickAt(ledgerT0.Add(3 * time.Hour))
	before, _ := f.episodeAt("192.0.2.10")
	stale := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2", age: admission.RootFreshness + time.Minute}))[0]
	wantLedgerReason(t, "stale observation", stale.Err, admission.ReasonStale)
	withSupport := f.arrival(evidenceSpec{cursor: "stale-primary", age: admission.RootFreshness + time.Minute})
	withSupport.Request.Support = []admission.EvidenceID{f.published(evidenceSpec{cursor: "fresh-support"})}
	wantLedgerReason(t, "stale primary with fresh support", f.arrive(withSupport)[0].Err, admission.ReasonStale)
	if after, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(after, before) {
		t.Fatalf("a stale observation changed the episode: %+v -> %+v", before, after)
	}
}

// Assess tolerates clock skew, but a future observation cannot establish
// an episode boundary or move the frontier ahead of the ledger's clock.
func TestAdmissionLedgerFutureObservationLeavesTheEpisode(t *testing.T) {
	for _, state := range []string{"absent", "queued", "ended", "answered", "verified boundary"} {
		t.Run(state, func(t *testing.T) {
			f := newLedgerFixture(t)
			f.begin()
			if state != "absent" {
				first := f.arrive(f.arrival(evidenceSpec{cursor: "first", age: time.Second}))[0]
				if first.Err != nil {
					t.Fatal(first.Err)
				}
				switch state {
				case "ended":
					if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
						t.Fatal(err)
					}
				case "answered":
					if _, _, _, err := f.l.Reserve(first.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
						t.Fatal(err)
					}
				case "verified boundary":
					expiry := f.wall.Add(time.Minute)
					f.finishArrival(first.Candidate, expiry, admission.DispositionApplied)
					f.tickAt(expiry.Add(-time.Second))
				}
			}
			before, existed := f.episodeAt("192.0.2.10")
			sequence := episodeSequenceIn(t, f.db)
			future := f.arrival(evidenceSpec{cursor: "future", age: -time.Second})
			if _, err := admission.Assess(future.Request.Target, []admission.Evidence{future.Evidence}, f.l.now); err != nil {
				t.Fatalf("skew must be inside assessment tolerance: %v", err)
			}
			out := f.arrive(future)[0]
			wantLedgerReason(t, "future observation", out.Err, admission.ReasonInvalid)
			if after, exists := f.episodeAt("192.0.2.10"); existed != exists || !reflect.DeepEqual(before, after) {
				t.Fatalf("future observation changed the row: %+v -> %+v", before, after)
			}
			if out.Created || out.Candidate != "" || episodeSequenceIn(t, f.db) != sequence {
				t.Fatalf("future observation allocated an identity: %+v", out)
			}
			genuine := f.arrive(f.arrival(evidenceSpec{cursor: "genuine"}))[0]
			if state == "answered" || state == "verified boundary" {
				wantLedgerReason(t, "genuine answered observation", genuine.Err, admission.ReasonExistingEffect)
			} else if genuine.Err != nil {
				t.Fatalf("genuine observation was suppressed: %+v", genuine)
			}
			if state == "absent" {
				if _, err := f.l.Terminate(genuine.Candidate, admission.ReasonPolicy); err != nil {
					t.Fatal(err)
				}
				f.tickAt(future.Evidence.ObservedAt())
				accepted := f.arrive(future)[0]
				if accepted.Err != nil || !accepted.Created || f.candidateOf(accepted.Candidate).Key.Generation != 2 {
					t.Fatalf("observation was still refused after the clock caught up: %+v", accepted)
				}
			}
		})
	}
}

// A degraded clock reading cannot end an episode: wall time alone does
// not prove a new one. The next trusted reading can.
func TestAdmissionLedgerKeepsTheEpisodeOnADegradedClock(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	// The wall moves an hour and a minute while an hour elapses.
	f.wall, f.since = ledgerT0.Add(admission.EpisodeQuiet+time.Minute), f.since+admission.EpisodeQuiet
	tick, err := f.l.Tick(admission.ClockReading{Wall: f.wall, BootID: ledgerBoot, SinceBoot: f.since})
	if err != nil || !tick.Degraded {
		t.Fatalf("tick = %+v, %v", tick, err)
	}
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if c := f.candidateOf(next.Candidate); next.Err != nil || c.Key.Episode != episode || c.Key.Generation != 2 {
		t.Fatalf("on a degraded clock = %+v %+v", next, c.Key)
	}
	if _, err = f.l.Terminate(next.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(admission.EpisodeQuiet + time.Minute))
	third := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(third.Candidate); third.Err != nil || c.Key.Episode == episode {
		t.Fatalf("on a trusted clock = %+v %+v", third, c.Key)
	}
}

// Deleting one kind cannot forget its generation while another kind
// retains the episode, including across reopen and repeated eviction.
func TestAdmissionLedgerDeletedEpisodeGenerationNeverRepeats(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	episode := f.candidateOf(first).Key.Episode
	other := f.arrival(evidenceSpec{cursor: "promotion"})
	other.Request.Kind = admission.KindPromote
	f.arrive(other)
	for generation := uint32(2); generation <= 3; generation++ {
		if _, err := f.l.Terminate(first, admission.ReasonPolicy); err != nil {
			t.Fatal(err)
		}
		f.endMany(admission.MaxEndedCandidates)
		if _, err := f.l.Candidate(first); err != errCandidateMissing {
			t.Fatalf("candidate still retained: %v", err)
		}
		reopened, err := OpenAdmissionLedger(f.db, f.reg)
		if err != nil {
			t.Fatal(err)
		}
		f.l = reopened
		f.tickAt(f.wall.Add(time.Second))
		next := f.arrive(f.arrival(evidenceSpec{cursor: string(first)}))[0]
		c := f.candidateOf(next.Candidate)
		if next.Err != nil || !next.Created || next.Candidate == first || c.Key.Episode != episode || c.Key.Generation != generation {
			t.Fatalf("generation after deletion: %+v %+v, want %d", next, c.Key, generation)
		}
		first = next.Candidate
	}
}

func TestAdmissionLedgerDeletedEpisodeAttemptStillAnswers(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	// A verified block would end the episode at its expiry, before its
	// details could be retired (I1); a preview does not.
	_, _, _, err := f.l.Observe(first, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(time.Minute))
	other := f.arrival(evidenceSpec{cursor: "promotion"})
	other.Request.Kind = admission.KindPromote
	kept := f.arrive(other)[0].Candidate
	if _, _, _, err = f.l.Reserve(kept, admission.LaneGeneral, f.wall.Add(2*admission.HistoryTarget)); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	f.tickAt(f.wall.Add(admission.HistoryTarget + time.Hour))
	if _, err = f.l.Candidate(first); err != errCandidateMissing {
		t.Fatalf("attempted candidate was not retired: %v", err)
	}
	reopened, err := OpenAdmissionLedger(f.db, f.reg)
	if err != nil {
		t.Fatal(err)
	}
	f.l = reopened
	f.tickAt(f.wall.Add(time.Second))
	wantLedgerReason(t, "retired attempt", f.arrive(f.arrival(evidenceSpec{cursor: "new-root"}))[0].Err, admission.ReasonExistingEffect)
	row, ok := f.episodeAt("192.0.2.10")
	if line, found := row.Line(admission.KindBlockIP); !ok || !found || line.Candidate != "" || !line.Answered || line.Generation != 1 {
		t.Fatalf("retired attempt proof: %+v", row)
	}
}

// An episode row lives only while a candidate it names does: deletion
// clears its reference but preserves generation and attempt proof. The
// last retained candidate takes the row. A target whose row is gone opens a new
// episode, so a retired candidate's ID is never minted again.
func TestAdmissionLedgerEpisodeRowsFollowTheirCandidates(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	block := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	promote := f.arrival(evidenceSpec{cursor: "offset=2"})
	promote.Request.Kind = admission.KindPromote
	kept := f.arrive(promote)[0].Candidate
	if _, err := f.l.Terminate(block, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.endMany(admission.MaxEndedCandidates)
	if _, err := f.l.Candidate(block); err != errCandidateMissing {
		t.Fatalf("the ended candidate was not evicted: %v", err)
	}
	if row, ok := f.episodeAt("192.0.2.10"); !ok || len(row.Lines) != 2 || row.Lines[0].Candidate != "" || row.Lines[0].Generation != 1 || row.Lines[1].Candidate != kept {
		t.Fatalf("after eviction = %+v %v", row, ok)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen after eviction: %v", err)
	}

	applied := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=3"}))[0].Candidate
	_, a, _, err := f.l.Reserve(applied, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	f.tickAt(f.wall.Add(admission.HistoryTarget + time.Hour))
	if _, err = f.l.Candidate(applied); err != errCandidateMissing {
		t.Fatalf("the applied candidate was not retired: %v", err)
	}
	if row, ok := f.episodeAt("192.0.2.11"); ok {
		t.Fatalf("the row outlived its candidate: %+v", row)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen after retirement: %v", err)
	}
	again := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=4"}))[0]
	if again.Err != nil || !again.Created || again.Candidate == applied {
		t.Fatalf("after retirement = %+v", again)
	}
}

// finishArrival reserves, runs and finishes the candidate an arrival
// queued, with an effect until expires.
func (f *ledgerFixture) finishArrival(id admission.CandidateID, expires time.Time, d admission.Disposition) {
	f.t.Helper()
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, expires)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		f.t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, d); err != nil {
		f.t.Fatal(err)
	}
}

// A verified block ends its episode at its original expiry, not an hour
// after the last observation: an observation before then is
// refused as an existing effect, and one at the expiry opens the next
// episode.
func TestAdmissionLedgerVerifiedBlockEndsItsEpisodeAtItsExpiry(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	expiry := ledgerT0.Add(20 * time.Minute)
	f.finishArrival(first, expiry, admission.DispositionApplied)
	if row, _ := f.episodeAt("192.0.2.10"); !row.Verified.Equal(expiry) {
		t.Fatalf("verified end = %v, want %v", row.Verified, expiry)
	}
	f.tickAt(expiry.Add(-time.Second))
	wantLedgerReason(t, "before the expiry", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonExistingEffect)
	f.tickAt(expiry)
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == f.candidateOf(first).Key.Episode {
		t.Fatalf("at the expiry = %+v %+v", next, c.Key)
	}
	if row, _ := f.episodeAt("192.0.2.10"); !row.Previous.Equal(expiry) || !row.Verified.IsZero() {
		t.Fatalf("next episode row = %+v", row)
	}
}

// A degraded clock holds the episode past the block expiry; reports it
// accepted during the hold cannot later become a new episode.
func TestAdmissionLedgerEarlierEpisodeReportsStayEarlier(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	expiry := ledgerT0.Add(20 * time.Minute)
	f.finishArrival(first, expiry, admission.DispositionApplied)
	// A degraded reading holds the episode past its verified boundary: the
	// wall moves two seconds further than the elapsed time.
	f.wall, f.since = ledgerT0.Add(25*time.Minute), f.since+25*time.Minute-2*time.Second
	if tick, err := f.l.Tick(admission.ClockReading{Wall: f.wall, BootID: ledgerBoot, SinceBoot: f.since}); err != nil || !tick.Degraded {
		t.Fatalf("tick = %+v, %v", tick, err)
	}
	old := f.arrival(evidenceSpec{cursor: "while-held"})
	wantLedgerReason(t, "held episode", f.arrive(old)[0].Err, admission.ReasonExistingEffect)
	f.tickAt(f.wall.Add(time.Second))
	wantLedgerReason(t, "report after hold", f.arrive(old)[0].Err, admission.ReasonStale)
	f.tickAt(ledgerT0.Add(26 * time.Minute))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "next-episode"}))[0]
	if next.Err != nil || !next.Created || next.Candidate == first {
		t.Fatalf("new episode: %+v", next)
	}
	row, _ := f.episodeAt("192.0.2.10")
	if !row.Previous.Equal(expiry) || !row.PriorLast.Equal(ledgerT0.Add(25*time.Minute)) {
		t.Fatalf("previous episode proof: %+v", row)
	}
	wantLedgerReason(t, "report after new episode", f.arrive(old)[0].Err, admission.ReasonStale)
}

// Subnet targets use the same transactional assignment and original
// verified boundary as address blocks, with a canonical prefix row key.
func TestAdmissionLedgerVerifiedSubnetEpisodeEndsAtExpiry(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	prefix, err := admission.CanonicalPrefix("192.0.2.0/24", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	e, err := f.ssh.Mint(admission.EvidenceInput{
		Check: "ssh_brute", FindingID: "0123456789abcdef", Severity: admission.SeverityHigh, Attribution: ledgerKind("ssh_brute"),
		Observation: admission.ObservationRef{Stream: "log:sshd_log", Cursor: "prefix=1", Version: 1},
		ObservedAt:  f.wall, Parser: admission.ParserRef{Name: "fixture", Version: 1}, Target: f.target("192.0.2.7"),
	})
	if err != nil {
		t.Fatal(err)
	}
	first := f.arrive(admission.Arrival{Request: admission.CandidateRequest{Kind: admission.KindBlockSubnet, Target: prefix, Primary: e.ID(), Entry: admission.EntryMailSubnet}, Evidence: e})[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("subnet arrival: %+v", first)
	}
	expiry := ledgerT0.Add(20 * time.Minute)
	f.finishArrival(first.Candidate, expiry, admission.DispositionApplied)
	episode := f.candidateOf(first.Candidate).Key.Episode
	if err = f.db.bolt.View(func(tx *bolt.Tx) error {
		row, ok, rowErr := loadEpisode(tx, prefix.Key())
		if rowErr != nil || !ok || !row.Verified.Equal(expiry) || row.ID != episode {
			t.Errorf("verified subnet row: %+v %v %v", row, ok, rowErr)
		}
		return rowErr
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("verified subnet open proof: %v", err)
	}
}

// A new threshold must be built entirely from observations after the
// previous verified expiry, including any supplied support.
func TestAdmissionLedgerNextEpisodeRefusesEarlierSupport(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	expiry := ledgerT0.Add(20 * time.Minute)
	f.finishArrival(first, expiry, admission.DispositionApplied)
	f.tickAt(expiry)
	before, _ := f.episodeAt("192.0.2.10")
	a := f.arrival(evidenceSpec{cursor: "offset=2"})
	a.Request.Support = []admission.EvidenceID{f.published(evidenceSpec{cursor: "before-expiry", age: time.Second})}
	wantLedgerReason(t, "earlier support", f.arrive(a)[0].Err, admission.ReasonStale)
	if after, _ := f.episodeAt("192.0.2.10"); !reflect.DeepEqual(before, after) {
		t.Fatal("earlier support changed the episode")
	}
}

// Only a verified block of the row's episode bounds it by its expiry: an
// unknown outcome cannot, a verified promotion leaves the
// episode to its quiet hour, and so does a block queued outside it.
func TestAdmissionLedgerOnlyAVerifiedBlockEndsItsEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	f.arrive(f.arrival(evidenceSpec{target: "192.0.2.12", cursor: "offset=3"}))
	f.nextGeneration()
	outside := f.published(evidenceSpec{target: "192.0.2.12", cursor: "offset=4"})
	_, direct := f.enqueue(f.request("192.0.2.12", outside))
	f.finishArrival(direct, ledgerT0.Add(20*time.Minute), admission.DispositionApplied)
	unknown := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	f.finishArrival(unknown, ledgerT0.Add(20*time.Minute), admission.DispositionUnknown)
	promote := f.arrival(evidenceSpec{target: "192.0.2.11", cursor: "offset=2"})
	promote.Request.Kind = admission.KindPromote
	promoted := f.arrive(promote)[0].Candidate
	f.finishArrival(promoted, ledgerT0.Add(20*time.Minute), admission.DispositionApplied)
	for _, addr := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		if row, ok := f.episodeAt(addr); !ok || !row.Verified.IsZero() || !row.End().Equal(ledgerT0.Add(admission.EpisodeQuiet)) {
			t.Errorf("%s: row = %+v %v", addr, row, ok)
		}
	}
}

// An attempt whose expiry was set on the engine's lease clock, lead ahead
// of admission time, ends its verified episode when its kernel element
// expires in admission time: the expiry less the lead. The
// block keeps its engine expiry. A lead at or below zero ends the episode
// at the expiry itself, never later. A lead longer than the block's life
// ends the episode at once: the next observation opens a new one.
func TestAdmissionLedgerVerifiedEpisodeEndsInAdmissionTime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lead, end time.Duration
	}{
		{"ahead", 30 * time.Minute, 20 * time.Minute},
		{"level", 0, 50 * time.Minute},
		{"behind", -time.Minute, 50 * time.Minute},
		{"past", 2 * time.Hour, -70 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLedgerFixture(t)
			f.begin()
			first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
			expires := ledgerT0.Add(50 * time.Minute)
			_, a, _, err := f.l.Reserve(first, admission.LaneGeneral, expires)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
				t.Fatal(err)
			}
			if in := f.intents()[a.Attempt.ID]; !in.ExpiresAt.Equal(expires) {
				t.Fatalf("intent expiry = %v, want %v", in.ExpiresAt, expires)
			}
			if _, _, err = f.l.FinishOnLease(a.Attempt.ID, admission.DispositionApplied, tc.lead); err != nil {
				t.Fatal(err)
			}
			if got, err := f.l.Attempt(a.Attempt.ID); err != nil || !got.ExpiresAt.Equal(expires) {
				t.Fatalf("attempt expiry = %v, error %v", got.ExpiresAt, err)
			}
			rows := f.pendingAudit()
			if len(rows) != 3 {
				t.Fatalf("audit rows = %d, want reserve, execute and finish", len(rows))
			}
			for _, row := range rows {
				if !row.ExpiresAt.Equal(expires) {
					t.Fatalf("audit expiry = %v, want %v", row.ExpiresAt, expires)
				}
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
				t.Fatalf("reopen with converted episode: %v", err)
			}
			end := ledgerT0.Add(tc.end)
			wantElapsed := f.ceilingState().Elapsed + max(end.Sub(f.wall), 0)
			if row, _ := f.episodeAt("192.0.2.10"); !row.Verified.Equal(end) || row.EndElapsed != wantElapsed {
				t.Fatalf("verified end = %v elapsed %v, want %v elapsed %v", row.Verified, row.EndElapsed, end, wantElapsed)
			}
			if c := f.candidateOf(first); !c.ExpiresAt.Equal(expires) {
				t.Fatalf("the block's expiry moved to %v", c.ExpiresAt)
			}
			if end.After(f.wall) {
				f.tickAt(end.Add(-time.Second))
				wantLedgerReason(t, "before the end", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonExistingEffect)
				f.tickAt(end)
			} else {
				f.tickAt(f.wall.Add(time.Second))
			}
			if next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]; next.Err != nil || !next.Created {
				t.Fatalf("at the end = %+v", next)
			}
		})
	}
}

// The converted episode boundary cannot retire an unknown lease early.
// Reopening must still prove both the audit time and retired flag.
func TestAdmissionLedgerLeaseRetirementProofSurvivesConversion(t *testing.T) {
	f := newLedgerFixture(t)
	expires := ledgerT0.Add(2 * time.Hour)
	u := f.unknownAt("192.0.2.114", expires)
	f.ackAll()
	f.tickAt(ledgerT0.Add(time.Hour))
	_, _, _, err := f.l.RetireUnproven(u.Attempt.ID)
	wantLedgerErr(t, "converted boundary is too early", err, admission.ErrNotReady)
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen before lease expiry: %v", err)
	}
	f.tickAt(expires)
	if _, a, changed, err := f.l.RetireUnproven(u.Attempt.ID); err != nil || !changed || !a.Retired || !a.ExpiresAt.Equal(expires) {
		t.Fatalf("retirement at lease expiry = %+v, %v, %v", a, changed, err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopen after lease retirement: %v", err)
	}
}

// ledgerRebootID is the fixture host's next boot.
const ledgerRebootID = "1f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"

// stepWall moves the wall by step while only elapsed passes: one degraded
// reading.
func (f *ledgerFixture) stepWall(step, elapsed time.Duration) {
	f.t.Helper()
	f.wall, f.since = f.wall.Add(step), f.since+elapsed
	if tick, err := f.l.Tick(admission.ClockReading{Wall: f.wall, BootID: ledgerBoot, SinceBoot: f.since}); err != nil || !tick.Degraded {
		f.t.Fatalf("step tick = %+v, %v", tick, err)
	}
}

// I3: a forward wall step is degraded for one reading and the next trusted
// reading carries admission time ahead. The episode holds until its quiet
// hour has elapsed too, then ends on both clocks.
func TestAdmissionLedgerForwardClockStepKeepsTheEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.stepWall(2*time.Hour, time.Minute)
	if tick := f.tickAt(f.wall.Add(time.Minute)); tick.Degraded {
		t.Fatal("the reading after the step is degraded")
	}
	held := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if c := f.candidateOf(held.Candidate); held.Err != nil || c.Key.Episode != episode || c.Key.Generation != 2 {
		t.Fatalf("after a forward step = %+v %+v", held, c.Key)
	}
	if row, _ := f.episodeAt("192.0.2.10"); row.EndElapsed != f.ceilingState().Elapsed+admission.EpisodeQuiet {
		t.Fatalf("elapsed end = %v, ceiling elapsed %v", row.EndElapsed, f.ceilingState().Elapsed)
	}
	if _, err := f.l.Terminate(held.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(admission.EpisodeQuiet))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == episode {
		t.Fatalf("after the quiet hour on both clocks = %+v %+v", next, c.Key)
	}
}

// A verified block's episode lasts as long as the block on elapsed time:
// a forward step leaves an observation answered by the block until its
// lifetime has elapsed.
func TestAdmissionLedgerVerifiedEpisodeOutlastsAForwardStep(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	// Some elapsed time first, so the verified row's elapsed end shows it.
	f.tickAt(f.wall.Add(time.Minute))
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0].Candidate
	expiry := f.wall.Add(20 * time.Minute)
	f.finishArrival(first, expiry, admission.DispositionApplied)
	if row, _ := f.episodeAt("192.0.2.10"); !row.Verified.Equal(expiry) || row.EndElapsed != f.ceilingState().Elapsed+20*time.Minute {
		t.Fatalf("verified row = %+v, ceiling elapsed %v", row, f.ceilingState().Elapsed)
	}
	f.stepWall(3*time.Hour, time.Minute)
	f.tickAt(f.wall.Add(time.Minute))
	wantLedgerReason(t, "after a forward step", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonExistingEffect)
	f.tickAt(f.wall.Add(18 * time.Minute))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == f.candidateOf(first).Key.Episode {
		t.Fatalf("after the block on both clocks = %+v %+v", next, c.Key)
	}
}

// A reboot grants no elapsed time: an episode whose quiet hour passed on
// the wall during downtime holds until the hour has elapsed on the new
// boot.
func TestAdmissionLedgerRebootGrantsNoEpisodeTime(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	boot := func(wall time.Time, since time.Duration) {
		f.wall, f.since = wall, since
		if tick, err := f.l.Tick(admission.ClockReading{Wall: wall, BootID: ledgerRebootID, SinceBoot: since}); err != nil || tick.Degraded {
			t.Fatalf("tick = %+v, %v", tick, err)
		}
	}
	before := f.ceilingState().Elapsed
	row, _ := f.episodeAt("192.0.2.10")
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatal(err)
	}
	boot(f.wall.Add(2*time.Hour), time.Minute)
	f.begin()
	if got, _ := f.episodeAt("192.0.2.10"); f.ceilingState().Elapsed != before || got.EndElapsed != row.EndElapsed {
		t.Fatal("reboot credited downtime or moved the saved end")
	}
	held := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if c := f.candidateOf(held.Candidate); held.Err != nil || c.Key.Episode != episode || c.Key.Generation != 2 {
		t.Fatalf("after downtime = %+v %+v", held, c.Key)
	}
	if _, err := f.l.Terminate(held.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	boot(f.wall.Add(admission.EpisodeQuiet), time.Minute+admission.EpisodeQuiet)
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == episode {
		t.Fatalf("after the hour on the new boot = %+v %+v", next, c.Key)
	}
}

// The first row with an elapsed end moves the ledger to schema 13, which
// older builds refuse; a row without one leaves the schema as it was.
func TestAdmissionLedgerElapsedEndRaisesTheSchema(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	if got := f.schema(); got != admissionSchemaVersion {
		t.Fatalf("new ledger schema = %d", got)
	}
	f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))
	row, _ := f.episodeAt("192.0.2.10")
	if got := f.schema(); got != admissionSchemaEpisodeElapsed || row.EndElapsed != f.ceilingState().Elapsed+admission.EpisodeQuiet {
		t.Fatalf("schema %d, elapsed end %v", got, row.EndElapsed)
	}
	row.EndElapsed = 0
	f.setSchema(admissionSchemaVersion)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return putEpisode(tx, f.target("192.0.2.10").Key(), row) }); err != nil {
		t.Fatal(err)
	}
	if got := f.schema(); got != admissionSchemaVersion {
		t.Fatalf("a row without an elapsed end raised the schema to %d", got)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatal(err)
	}
}

// A daemon restart on the same boot keeps the elapsed time that passed
// meanwhile, so the episode ends after its quiet hour as before.
func TestAdmissionLedgerSameBootRestartKeepsEpisodeTime(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(admission.EpisodeQuiet))
	f.begin()
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == episode {
		t.Fatalf("after the hour across a restart = %+v %+v", next, c.Key)
	}
}

// A backward step keeps the existing answer: an observation dated before
// the episode's last one belongs to it, the readings stay degraded until
// the wall catches up with admission time, and the episode ends only once
// its quiet hour has passed on both clocks.
func TestAdmissionLedgerBackwardClockStepKeepsTheEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1"}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	start := f.wall
	f.stepWall(-30*time.Minute, time.Minute)
	wantLedgerReason(t, "after a backward step", f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0].Err, admission.ReasonStale)
	if row, _ := f.episodeAt("192.0.2.10"); row.ID != episode || !row.Last.Equal(start) {
		t.Fatalf("a backward step changed the episode: %+v", row)
	}
	if tick := f.tickAt(start.Add(admission.EpisodeQuiet)); tick.Degraded {
		t.Fatal("the wall caught up but the reading is degraded")
	}
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=3"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || !next.Created || c.Key.Episode == episode {
		t.Fatalf("after the hour on both clocks = %+v %+v", next, c.Key)
	}
}

// Every runtime writer anchors a legacy row, even when Last does not
// move. Rewriting a row that already has an anchor must preserve it.
func TestAdmissionLedgerEpisodeWritesAnchorLegacyRows(t *testing.T) {
	for _, path := range []string{"coalesced", "answered", "unresolved", "verified", "forget", "live start"} {
		for _, anchored := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/legacy", true: "/anchored"}[anchored], func(t *testing.T) {
				f := newLedgerFixture(t)
				f.begin()
				first := f.arrive(f.arrival(evidenceSpec{cursor: "first"}))[0].Candidate
				other := f.arrival(evidenceSpec{cursor: "other"})
				other.Request.Kind = admission.KindPromote
				kept := f.arrive(other)[0].Candidate
				switch path {
				case "answered", "live start":
					if _, _, _, err := f.l.Observe(first, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil {
						t.Fatal(err)
					}
				case "unresolved":
					f.finishArrival(first, f.wall.Add(time.Hour), admission.DispositionUnknown)
				case "verified":
					f.finishArrival(first, f.wall.Add(20*time.Minute), admission.DispositionApplied)
				}
				row, found := f.episodeAt("192.0.2.10")
				if !found {
					t.Fatal("missing fixture episode")
				}
				if anchored {
					row.EndElapsed += time.Hour
				} else {
					row.EndElapsed = 0
				}
				if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
					return putEpisode(tx, f.target("192.0.2.10").Key(), row)
				}); err != nil {
					t.Fatal(err)
				}
				if !anchored {
					f.setSchema(admissionSchemaVersion)
				}
				before := f.snapshot()
				if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil || !reflect.DeepEqual(before, f.snapshot()) {
					t.Fatalf("open rewrote a legacy row: %v", err)
				}
				want := row.EndElapsed
				if !anchored {
					want = f.ceilingState().Elapsed + row.End().Sub(f.wall)
				}
				switch path {
				case "forget":
					candidate := f.candidateOf(first)
					if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
						q, err := f.l.openQueue(tx, f.wall)
						if err != nil {
							return err
						}
						return q.forgetLine(first, candidate)
					}); err != nil {
						t.Fatal(err)
					}
				case "live start":
					if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
						t.Fatal(err)
					}
				default:
					result := f.arrive(f.arrival(evidenceSpec{cursor: "same-time-new-root"}))[0]
					if path == "coalesced" {
						if result.Err != nil || result.Created || result.Candidate != first {
							t.Fatalf("coalesced: %+v", result)
						}
					} else {
						wantLedgerReason(t, path, result.Err, admission.ReasonExistingEffect)
					}
				}
				got, found := f.episodeAt("192.0.2.10")
				if !found || got.ID != row.ID || !got.Last.Equal(row.Last) || !got.Verified.Equal(row.Verified) || got.EndElapsed != want || f.schema() != admissionSchemaEpisodeElapsed {
					t.Fatalf("writer lost the boundary: %+v, want elapsed %v, schema %d", got, want, f.schema())
				}
				line, found := got.Line(admission.KindPromote)
				if !found || line.Candidate != kept {
					t.Fatal("writer lost the retained line")
				}
				if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
					t.Fatalf("reopen after write: %v", err)
				}
			})
		}
	}
}

// A missing boot identity is a rejected reading, never downtime credit.
func TestAdmissionLedgerMissingBootKeepsEpisodeTime(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	f.arrive(f.arrival(evidenceSpec{cursor: "first"}))
	before := f.snapshot()
	_, err := f.l.Tick(admission.ClockReading{Wall: f.wall.Add(2 * time.Hour), SinceBoot: f.since + 2*time.Hour})
	wantLedgerReason(t, "missing boot", err, admission.ReasonInvalid)
	if !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("missing boot changed persisted clock or episode time")
	}
}

// An unrepresentable legacy anchor is a transaction failure, not an
// arrival refusal that could commit candidate changes without its row.
func TestAdmissionLedgerEpisodeAnchorFailureRollsBack(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	f.arrive(f.arrival(evidenceSpec{cursor: "first"}))
	row, _ := f.episodeAt("192.0.2.10")
	row.EndElapsed = 0
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		s, err := loadCeilingState(tx)
		if err != nil {
			return err
		}
		s.Elapsed = time.Duration(1<<63-1) - time.Minute
		if err = putCeilingState(tx, s); err != nil {
			return err
		}
		return putEpisode(tx, f.target("192.0.2.10").Key(), row)
	}); err != nil {
		t.Fatal(err)
	}
	f.setSchema(admissionSchemaVersion)
	before := f.snapshot()
	arrivals := []admission.Arrival{f.arrival(evidenceSpec{cursor: "coalesced-root"})}
	got, revision, err := f.l.EnqueueGroup(arrivals, nil)
	if !isCorrupt(err) || got != nil || revision != 0 {
		t.Fatalf("anchor failure committed as a refusal: %+v %d %v", got, revision, err)
	}
	if !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("anchor failure changed evidence, candidate, episode or schema")
	}
}

// An observation from before a forward step, placed on the stepped reading,
// opens an episode whose quiet hour runs on elapsed time from that reading:
// a report twenty-one minutes later still joins it.
func TestAdmissionLedgerLateObservationAfterAForwardStepKeepsTheEpisode(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	f.stepWall(40*time.Minute, time.Second)
	first := f.arrive(f.arrival(evidenceSpec{cursor: "offset=1", age: 40 * time.Minute}))[0]
	episode := f.candidateOf(first.Candidate).Key.Episode
	if row, _ := f.episodeAt("192.0.2.10"); row.EndElapsed != f.ceilingState().Elapsed+admission.EpisodeQuiet {
		t.Fatalf("elapsed end = %v, ceiling elapsed %v", row.EndElapsed, f.ceilingState().Elapsed)
	}
	if _, err := f.l.Terminate(first.Candidate, admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	f.tickAt(f.wall.Add(21 * time.Minute))
	next := f.arrive(f.arrival(evidenceSpec{cursor: "offset=2"}))[0]
	if c := f.candidateOf(next.Candidate); next.Err != nil || c.Key.Episode != episode || c.Key.Generation != 2 {
		t.Fatalf("21 minutes after a late report = %+v %+v", next, c.Key)
	}
}

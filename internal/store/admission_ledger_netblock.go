package store

import (
	"bytes"
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// admissionNetblockBucket holds one record per source range, keyed by its
// prefix: the verified address blocks in it that count toward a netblock,
// and the latest range verified on exactly it. Its first record sets
// featureNetblock.
const admissionNetblockBucket = "adm:netblock"

// netblockRecordLimit bounds the source range records; tests lower it.
var netblockRecordLimit = admission.TemporaryCapacity

// SetNetblockPolicy sets the rule verified blocks are indexed for. The
// zero policy records nothing.
func (l *AdmissionLedger) SetNetblockPolicy(p admission.NetblockPolicy) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.netblock = p
}

// SetC2Listed installs the lookup naming the addresses on the C2
// blocklist: where local processes connect, never a source of attacks, so
// their blocks never count toward a netblock. It runs under the ledger's
// lock. nil lists none.
func (l *AdmissionLedger) SetC2Listed(listed func(netip.Addr) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.c2Listed = listed
}

// loadNetblock is p's record; false when it has none. A record that fails
// to decode reads as none: the table is bookkeeping and must never block
// an outcome.
func loadNetblock(tx *bolt.Tx, p netip.Prefix) (admission.NetblockRecord, bool) {
	b := tx.Bucket([]byte(admissionNetblockBucket))
	if b == nil {
		return admission.NetblockRecord{}, false
	}
	key := []byte(p.String())
	return decodeNetblock(key, b.Get(key))
}

func decodeNetblock(key, raw []byte) (admission.NetblockRecord, bool) {
	r, err := admission.UnmarshalNetblockRecord(raw)
	if err != nil || r.Prefix.String() != string(key) {
		return admission.NetblockRecord{}, false
	}
	return r, true
}

// putNetblock stores p's record. A new range always gets one: a full
// table makes room first (netblockRoom).
func (q *queueTx) putNetblock(p netip.Prefix, r admission.NetblockRecord) error {
	r.Prefix = p
	data, err := r.MarshalBinary()
	if err != nil {
		return err
	}
	return q.putBounded(admissionNetblockBucket, featureNetblock, []byte(p.String()), data, q.netblockRoom)
}

// netblockTenant is a live record's standing when a full table evicts.
type netblockTenant struct {
	key     []byte
	marked  bool
	counted int
	expires time.Time
}

// weaker orders tenants weakest first: a record without an unexpired range
// mark before any record with one, then the fewest blocks inside the
// window, then the earliest expiry. Marks come only from verified ranges
// on exactly that prefix, so they cost far more to make than single blocks.
func weaker(a, b netblockTenant) int {
	if a.marked != b.marked {
		if a.marked {
			return 1
		}
		return -1
	}
	if c := cmp.Compare(a.counted, b.counted); c != 0 {
		return c
	}
	if c := a.expires.Compare(b.expires); c != 0 {
		return c
	}
	return bytes.Compare(a.key, b.key)
}

// netblockRoom makes room for a new range. A full table keeps the limit
// minus a tenth: it deletes expired, unreadable and misplaced records,
// then the weakest live ones until that much room is free. So a full table
// decodes once per tenth of the limit in new ranges, even when records
// expire one at a time. Only existing records compete for the remaining
// slots. If too few are unmarked, even an unmarked arrival can evict a mark.
func (q *queueTx) netblockRoom(b *bolt.Bucket) (bool, error) {
	if countRows(b) < netblockRecordLimit {
		return true, nil
	}
	var gone [][]byte
	var live []netblockTenant
	if err := b.ForEach(func(k, v []byte) error {
		r, ok := decodeNetblock(k, v)
		if !ok || r.Expired(q.now) {
			gone = append(gone, bytes.Clone(k))
			return nil
		}
		marked := !r.Answered.IsZero() && q.now.Before(r.Answered.Add(admission.HistoryRetention))
		live = append(live, netblockTenant{key: bytes.Clone(k), marked: marked, counted: r.Count(q.now, q.netblock), expires: r.ExpiresAt()})
		return nil
	}); err != nil {
		return false, err
	}
	if extra := len(live) - (netblockRecordLimit - max(netblockRecordLimit/10, 1)); extra > 0 {
		slices.SortFunc(live, weaker)
		for _, t := range live[:extra] {
			gone = append(gone, t.key)
		}
	}
	return true, deleteRows(b, gone)
}

// indexBlock records block c, verified at at, in its source range while
// the netblock rule is on. A block whose entry is central intelligence
// never counts at its verification; a local claim of a verified one counts
// under the claim's entry. An IPv4 mail login spray block never counts (an
// IPv6 /64 is one source, so its spray blocks do), nor does a block of a
// listed C2 server.
func (q *queueTx) indexBlock(c admission.Candidate, at time.Time) error {
	addr, ok := c.Key.Target.Addr()
	if !q.netblock.Enabled || c.Key.Kind != admission.KindBlockIP || c.Central != 0 || !ok {
		return nil
	}
	// A claim cleared the mark before the outcome; its reason is unknown here.
	if c.Entry == admission.EntryCentral {
		return nil
	}
	if addr.Is4() && admission.StampedPreviewFlip(c.Entry, c.PreviewTTL) == admission.FlipMailLoginSpray {
		return nil
	}
	if q.c2Listed != nil && q.c2Listed(addr) {
		return nil
	}
	p := admission.SourceRange(addr)
	r, _ := loadNetblock(q.tx, p)
	r, added := r.Add(addr, at, q.now, q.netblock)
	if !added {
		return nil
	}
	if err := q.putNetblock(p, r); err != nil {
		return err
	}
	// A late claim keeps the original verification time. It can be
	// outside the window or too old to keep in a full record.
	n := r.Count(q.now, q.netblock)
	member := admission.NetblockMember{Addr: addr, Verified: at}
	if n >= q.netblock.Threshold && slices.Contains(r.Members[:n], member) {
		q.netblockDue = p
	}
	return nil
}

type netblockDeriver func(*queueTx, []admission.EvidenceID) error

// updateWithNetblock keeps successful ranges atomic with their blocks.
// Placement can fail after modifying the queue, even at flush. Roll that
// transaction back and repeat the write once without deriving ranges, still
// under the ledger lock. A commit error must reach the caller.
func (l *AdmissionLedger) updateWithNetblock(op string, write func(*bolt.Tx, netblockDeriver) error) error {
	var retry bool
	err := l.update(op, func(tx *bolt.Tx) error {
		var attempted bool
		derive := func(q *queueTx, roots []admission.EvidenceID) error {
			arrival, ok := q.deriveNetblock(roots)
			if !ok {
				return nil
			}
			attempted = true
			_, _, _, err := l.arriveTx(q, arrival)
			return unlessRefused(err)
		}
		err := write(tx, derive)
		retry = attempted && err != nil
		return err
	})
	if !retry {
		return err
	}
	return l.update(op, func(tx *bolt.Tx) error {
		return write(tx, func(*queueTx, []admission.EvidenceID) error { return nil })
	})
}

// deriveNetblock consumes the pending prefix without writing to the ledger.
// Only a free prefix with readable support can produce a range arrival.
func (q *queueTx) deriveNetblock(roots []admission.EvidenceID) (admission.Arrival, bool) {
	p := q.netblockDue
	q.netblockDue = netip.Prefix{}
	if !p.IsValid() {
		return admission.Arrival{}, false
	}
	target, err := admission.CanonicalPrefix(p.String(), admission.Caps{IPv6: true})
	if err != nil || q.rangeHeld(target) {
		return admission.Arrival{}, false
	}
	evidence, err := loadRoots(q.tx, q.reg, roots)
	if err != nil || len(evidence) == 0 {
		return admission.Arrival{}, false
	}
	root := slices.MaxFunc(evidence, func(a, b admission.Evidence) int {
		return cmp.Or(a.ObservedAt().Compare(b.ObservedAt()), cmp.Compare(a.ID(), b.ID()))
	})
	req := admission.CandidateRequest{Kind: admission.KindBlockSubnet, Target: target, Primary: root.ID(), Entry: admission.EntryNetblock, Preview: !q.netblock.Execute}
	return admission.Arrival{Request: req, Evidence: root}, true
}

// rangeHeld reports whether a range candidate in the queue, or a range
// effect in force, covers target. A record it cannot read holds every
// prefix: deriving is best effort and must not fail the outcome.
func (q *queueTx) rangeHeld(target admission.Target) bool {
	live, err := q.live()
	if err != nil {
		return true
	}
	for _, lc := range live {
		if lc.c.Key.Kind == admission.KindBlockSubnet && lc.c.Key.Target.Covers(target) {
			return true
		}
	}
	b := q.tx.Bucket([]byte(admissionEffectsBucket))
	if b == nil {
		return false
	}
	held := false
	err = b.ForEach(func(k, v []byte) error {
		rec, decodeErr := admission.UnmarshalEffectRecord(k, v)
		held = held || (decodeErr == nil && rec.Kind() == admission.KindBlockSubnet && rec.Holds() && rec.ExpiresAt.After(q.now) && rec.Target.Covers(target))
		return decodeErr
	})
	return held || err != nil
}

// unlessRefused is err unless it is the ledger refusing the work, as it
// refuses an arrival.
func unlessRefused(err error) error {
	if _, refused := admission.ReasonOf(err); refused || errors.Is(err, admission.ErrCandidateTerminal) || errors.Is(err, admission.ErrTransitionConflict) {
		return nil
	}
	return err
}

// netblockSupported reports whether the rule still supports the range.
// Losing support is a silent opt-out, even when evidence also expires.
func (q *queueTx) netblockSupported(c admission.Candidate) bool {
	if c.Entry != admission.EntryNetblock {
		return true
	}
	if !q.netblock.Enabled {
		return false
	}
	r, ok := loadNetblock(q.tx, c.Key.Target.Prefix())
	return ok && r.Count(q.now, q.netblock) >= q.netblock.Threshold
}

// answerRange records verified range p on the source range it is exactly,
// while the rule is on: the blocks verified before it never count again,
// even once the range is lifted or swept. A wider or narrower range
// answers nothing here.
func (q *queueTx) answerRange(p netip.Prefix, at time.Time) error {
	if !q.netblock.Enabled || p != admission.SourceRange(p.Addr()) {
		return nil
	}
	rec, _ := loadNetblock(q.tx, p)
	return q.putNetblock(p, rec.Answer(at))
}

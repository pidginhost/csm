package store

import (
	"bytes"
	"cmp"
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
	return q.putNetblock(p, r)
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

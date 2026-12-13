package store

import (
	"net/netip"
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

// putNetblock stores p's record. A full table first deletes every record
// older than the history.
func (q *queueTx) putNetblock(p netip.Prefix, r admission.NetblockRecord) error {
	r.Prefix = p
	data, err := r.MarshalBinary()
	if err != nil {
		return err
	}
	return q.putBounded(admissionNetblockBucket, featureNetblock, []byte(p.String()), data, q.netblockRoom)
}

type netblockFullScan struct {
	root  uint64
	until time.Time
}

// A batch can claim many new prefixes at one clock reading. Once a scan
// finds no room, skip the rest. Across transactions reuse that result
// only for the same bbolt root page before the first expiry. Inline
// buckets have no root page of their own.
func (q *queueTx) netblockRoom(b *bolt.Bucket) (bool, error) {
	root := uint64(b.Root())
	if q.netblockFull || (root != 0 && root == q.lastFullScan.root && q.now.Before(q.lastFullScan.until)) {
		return false, nil
	}
	var earliest time.Time
	room, err := tableRoom(b, netblockRecordLimit, func(k, v []byte) bool {
		r, ok := decodeNetblock(k, v)
		if !ok || r.Expired(q.now) {
			return true
		}
		if end := r.ExpiresAt(); earliest.IsZero() || end.Before(earliest) {
			earliest = end
		}
		return false
	})
	if err == nil && !room {
		q.netblockFull = true
		q.tx.OnCommit(func() { *q.lastFullScan = netblockFullScan{root: root, until: earliest} })
	}
	return room, err
}

// indexBlock records block c, verified at at, in its source range while
// the netblock rule is on. A block central intelligence alone placed
// counts once a local claim makes it local. An IPv4 mail login spray block
// never counts (an IPv6 /64 is one source, so its spray blocks do), nor
// does a block of a listed C2 server.
func (q *queueTx) indexBlock(c admission.Candidate, at time.Time) error {
	addr, ok := c.Key.Target.Addr()
	if !q.netblock.Enabled || c.Key.Kind != admission.KindBlockIP || c.Central != 0 || !ok {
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

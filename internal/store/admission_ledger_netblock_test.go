package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

func netblockOn(threshold int) admission.NetblockPolicy {
	return admission.NetblockPolicy{Enabled: true, Threshold: threshold, Window: admission.HistoryRetention}
}

// netblockRecord is the stored record of the source range cidr.
func (f *ledgerFixture) netblockRecord(cidr string) (admission.NetblockRecord, bool) {
	f.t.Helper()
	var r admission.NetblockRecord
	var found bool
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		r, found = loadNetblock(tx, netip.MustParsePrefix(cidr))
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return r, found
}

// wantNetblock fails unless the source range cidr counts exactly addrs at
// the fixture's reading.
func (f *ledgerFixture) wantNetblock(what, cidr string, addrs ...string) {
	f.t.Helper()
	r, _ := f.netblockRecord(cidr)
	var got []string
	for _, m := range r.Members {
		got = append(got, m.Addr.String())
	}
	slices.Sort(got)
	if n := r.Count(f.wall, netblockOn(3)); n != len(addrs) || !slices.Equal(got, addrs) {
		f.t.Fatalf("%s: %s counts %d of %v, want %v", what, cidr, n, got, addrs)
	}
}

// verifiedReq reserves, runs and verifies the block req asks for, lasting
// ttl.
func (f *ledgerFixture) verifiedReq(req admission.CandidateRequest, ttl time.Duration) admission.AttemptRecord {
	f.t.Helper()
	_, id := f.enqueue(req)
	return f.verifiedID(id, ttl)
}

func (f *ledgerFixture) verifiedID(id admission.CandidateID, ttl time.Duration) admission.AttemptRecord {
	f.t.Helper()
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(ttl))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		f.t.Fatal(err)
	}
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		f.t.Fatalf("finish = %+v, %v", c, err)
	}
	return a
}

// sprayRequest is a mail login spray block of addr: a scan block with the
// lifetime the spray selected.
func (f *ledgerFixture) sprayRequest(addr string) admission.CandidateRequest {
	f.t.Helper()
	req := f.request(addr, f.published(evidenceSpec{target: addr, cursor: "spray-" + addr}))
	req.PreviewTTL = time.Hour
	return req
}

// Verified address blocks count toward their source range. A block
// central intelligence alone placed, an IPv4 mail login spray block and a
// block of a listed C2 server do not; an IPv6 spray block counts toward
// its /64.
func TestNetblockIndexCountsVerifiedBlocks(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	listed := netip.MustParseAddr("203.0.113.9")
	f.l.SetC2Listed(func(a netip.Addr) bool { return a == listed })
	for _, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
	}
	f.verifiedReq(f.centralRequest("203.0.113.4", "central-4"), time.Hour)
	f.verifiedReq(f.sprayRequest("203.0.113.5"), time.Hour)
	f.verifiedWith(listed.String(), admission.SeverityHigh, time.Hour)
	f.wantNetblock("an IPv4 range", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3")
	f.verifiedReq(f.sprayRequest("2001:db8::5"), time.Hour)
	f.wantNetblock("an IPv6 range", "2001:db8::/64", "2001:db8::5")
}

// A selected lifetime on a derived block does not make it a scan spray.
func TestNetblockDerivedAddressEntries(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	entries := []admission.Entry{admission.EntryChallengeTimeout, admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryPermblock}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		for i, entry := range entries {
			c := admission.Candidate{
				Key:   admission.CandidateKey{Kind: admission.KindBlockIP, Target: f.target(fmt.Sprintf("192.0.2.%d", i+1))},
				Entry: entry, PreviewTTL: admission.LongLifetime,
			}
			if err = q.indexBlock(c, f.wall); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.wantNetblock("derived entries", "192.0.2.0/24", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
}

// With the rule off a verified block writes no record and no feature bit,
// so a host that never enabled netblock keeps its rollback. The first
// record creates the table under the netblock bit at the same schema; a
// newer bit refuses the ledger and a table without its bit is damage.
func TestAdmissionLedgerNetblockSetsFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	before, _ := f.metaFeatures()
	schema := f.schema()
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(admissionNetblockBucket)) != nil {
			t.Error("the rule off created the netblock table")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if before&featureNetblock != 0 {
		t.Fatalf("features = %#x with the rule off", before)
	}
	f.l.SetNetblockPolicy(netblockOn(3))
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	bits, _ := f.metaFeatures()
	if bits != before|featureNetblock || f.schema() != schema {
		t.Fatalf("features = %#x, schema = %d; want %#x at schema %d", bits, f.schema(), before|featureNetblock, schema)
	}
	f.reopen()
	f.wantNetblock("after a reopen", "203.0.113.0/24", "203.0.113.2")
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|1<<9))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureNetblock))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("a netblock table without its bit: %v, want a corrupt record", err)
	}
}

// A block whose slot expired before its outcome still counts, at its
// verification. A central-only block counts once a local arrival claims
// it, also at its verification rather than at the claim.
func TestNetblockIndexFollowsLateOutcomesAndLocalClaims(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	a := f.reservedAt("203.0.113.1", f.wall.Add(time.Minute))
	if _, _, granted, err := f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	f.tickAt(a.ExpiresAt)
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		t.Fatalf("finish after expiry = %+v, %v", c, err)
	}
	if _, found := f.effectOf(a); found {
		t.Fatal("a late outcome restored an expired slot")
	}
	f.wantNetblock("a late outcome", "203.0.113.0/24", "203.0.113.1")
	f.begin()
	res := f.arrive(f.centralArrivalOf("203.0.113.2", "central-2"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	verified := f.wall
	f.verifiedID(res.Candidate, time.Hour)
	f.wantNetblock("a central-only block", "203.0.113.0/24", "203.0.113.1")
	f.tickAt(f.wall.Add(time.Minute))
	local := f.arrive(f.arrival(evidenceSpec{target: "203.0.113.2", cursor: "local-2"}))[0]
	if local.Claimed == nil {
		t.Fatalf("local arrival = %+v, want a claim", local)
	}
	f.wantNetblock("a claimed block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2")
	r, _ := f.netblockRecord("203.0.113.0/24")
	for _, m := range r.Members {
		if m.Addr.String() == "203.0.113.2" && !m.Verified.Equal(verified) {
			t.Fatalf("claimed member verified %v, want its block's verification %v", m.Verified, verified)
		}
	}
}

// A range verified on exactly a source range answers the blocks verified
// before it, and that mark outlives the range: two held checks that miss
// it and its expiry sweep remove its record, yet an earlier block a local
// claim makes countable still does not count. A block after it does. A
// range narrower or wider than the source range answers nothing.
func TestNetblockRangeMarkOutlivesTheRange(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	res := f.arrive(f.centralArrivalOf("203.0.113.4", "central-4"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, 3*time.Hour)
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("before the range", "203.0.113.0/24", "203.0.113.1", "203.0.113.2")
	f.tickAt(f.wall.Add(time.Minute))
	_, r := f.verifiedRange("203.0.113.0/24", "203.0.113.7", admission.SeverityHigh, 2*time.Hour)
	f.wantNetblock("after the range", "203.0.113.0/24")
	for range 2 {
		asked, err := f.l.HeldEffects(10)
		if err != nil {
			t.Fatal(err)
		}
		held := make([]bool, len(asked))
		for i, h := range asked {
			held[i] = h.Action != r.Attempt.ID
		}
		f.observeHeld(asked, held...)
	}
	if rec, found := f.effectOf(r); !found || rec.Gone.IsZero() {
		t.Fatalf("range record %+v, %v; want it gone", rec, found)
	}
	f.ackAll()
	f.tickAt(r.ExpiresAt)
	if rec, found := f.effectOf(r); found {
		t.Fatalf("the range record %+v outlived its expiry", rec)
	}
	local := f.arrive(f.arrival(evidenceSpec{target: "203.0.113.4", cursor: "local-4"}))[0]
	if local.Claimed == nil {
		t.Fatalf("local arrival = %+v, want a claim", local)
	}
	f.wantNetblock("after the range is gone", "203.0.113.0/24")
	f.verifiedWith("203.0.113.3", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a block after the range", "203.0.113.0/24", "203.0.113.3")

	f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	f.verifiedRange("198.51.100.0/25", "198.51.100.7", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a narrower range", "198.51.100.0/24", "198.51.100.1")
	f.verifiedWith("2001:db8:0:1::1", admission.SeverityHigh, time.Hour)
	f.verifiedRange("2001:db8::/48", "2001:db8:0:1::7", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a wider range", "2001:db8:0:1::/64", "2001:db8:0:1::1")
	for _, cidr := range []string{"198.51.100.0/25", "2001:db8::/48"} {
		if r, found := f.netblockRecord(cidr); found {
			t.Fatalf("the index holds %s, not a source range: %+v", cidr, r)
		}
	}
}

// The table holds a bounded number of source ranges. Full of live
// records it drops a new range's block while existing ranges still
// count; once records are older than the history, or fail to decode,
// they make room.
func TestNetblockTableEvictsStaleRecords(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 2
	t.Cleanup(func() { netblockRecordLimit = prev })
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	if _, found := f.netblockRecord("192.0.2.0/24"); found {
		t.Fatal("a full table took a new range")
	}
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a full table", "203.0.113.0/24", "203.0.113.1", "203.0.113.2")
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionNetblockBucket)).Put([]byte("198.51.100.0/24"), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if r, found := f.netblockRecord("198.51.100.0/24"); found {
		t.Fatalf("a damaged record decoded as %+v", r)
	}
	f.tickAt(f.wall.Add(admission.HistoryRetention))
	f.verifiedWith("192.0.2.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("after the history passed", "192.0.2.0/24", "192.0.2.2")
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionNetblockBucket))
		for _, key := range []string{"203.0.113.0/24", "198.51.100.0/24"} {
			if b.Get([]byte(key)) != nil {
				t.Errorf("stale record %s survived", key)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNetblockLateRangeAnswersMembers(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	const cidr = "2001:db8:1::/64"
	f.verifiedWith("2001:db8:1::1", admission.SeverityHigh, time.Hour)
	_, id := f.rangeQueued(cidr, "2001:db8:1::2", admission.SeverityHigh)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, granted, err := f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	f.tickAt(a.ExpiresAt)
	if _, found := f.effectOf(a); found {
		t.Fatal("the range still has its expired slot")
	}
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		t.Fatalf("finish after expiry = %+v, %v", c, err)
	}
	if r, found := f.netblockRecord(cidr); !found || !r.Answered.Equal(f.wall) || len(r.Members) != 0 {
		t.Fatalf("late range left %+v, want only the verification mark", r)
	}
	if _, found := f.effectOf(a); found {
		t.Fatal("late verification restored an expired slot")
	}
}

// A valid checksum alone does not tie a record to its source prefix.
func TestNetblockDamagedRecords(t *testing.T) {
	for _, damage := range []string{"misplaced members", "misplaced mark", "unreadable", "nested bucket"} {
		f := liveLedgerFixture(t)
		f.l.SetNetblockPolicy(netblockOn(3))
		if damage == "misplaced mark" {
			f.verifiedRange("198.51.100.0/24", "198.51.100.2", admission.SeverityHigh, time.Hour)
		} else {
			f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
		}
		const cidr = "192.0.2.0/24"
		if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte(admissionNetblockBucket))
			switch damage {
			case "unreadable":
				return b.Put([]byte(cidr), []byte("damaged"))
			case "nested bucket":
				_, err := b.CreateBucket([]byte(cidr))
				return err
			}
			return b.Put([]byte(cidr), b.Get([]byte("198.51.100.0/24")))
		}); err != nil {
			t.Fatal(err)
		}
		if r, found := f.netblockRecord(cidr); found {
			t.Errorf("accepted %s as %+v", damage, r)
		}
		a := f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
		if effect, found := f.effectOf(a); !found || !effect.Verified() {
			t.Fatal("damage prevented verification")
		}
		f.wantNetblock(damage, cidr, "192.0.2.1")
	}
}

// Repeatedly dropping new prefixes must not decode every live record
// again for each insertion in a group.
func TestNetblockFullTableWork(t *testing.T) {
	f := liveLedgerFixture(t)
	prev := netblockRecordLimit
	t.Cleanup(func() { netblockRecordLimit = prev })
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		put := func(i int) error {
			p := netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/64", i))
			return q.putNetblock(p, admission.NetblockRecord{Answered: f.wall})
		}
		netblockRecordLimit = 128
		for i := range netblockRecordLimit {
			if err = put(i); err != nil {
				return err
			}
		}
		allocs := testing.AllocsPerRun(3, func() {
			if err == nil {
				err = put(netblockRecordLimit)
			}
		})
		if allocs >= float64(netblockRecordLimit) {
			t.Errorf("a repeated full-table rejection allocated %.0f times for %d records", allocs, netblockRecordLimit)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.l.SetNetblockPolicy(netblockOn(3))
	const cidr = "2001:db8:80::/64"
	for _, addr := range []string{"2001:db8:80::1", "2001:db8:80::2"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
		if _, ok := f.netblockRecord(cidr); ok {
			t.Fatal("a full table accepted another prefix")
		}
	}
	f.tickAt(f.wall.Add(admission.HistoryRetention))
	f.verifiedWith("2001:db8:80::3", admission.SeverityHigh, time.Hour)
	f.wantNetblock("first expiry", cidr, "2001:db8:80::3")
}

func TestNetblockFullTableAfterDamage(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 2
	t.Cleanup(func() { netblockRecordLimit = prev })
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionNetblockBucket))
		return b.Put([]byte("192.0.2.0/24"), b.Get([]byte("198.51.100.0/24")))
	}); err != nil {
		t.Fatal(err)
	}
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("evicted misplaced record", "203.0.113.0/24", "203.0.113.2")
	f.wantNetblock("kept live record", "198.51.100.0/24", "198.51.100.1")
}

func TestNetblockFullTableRollback(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 1
	t.Cleanup(func() { netblockRecordLimit = prev })
	abort := errors.New("abort after filling table")
	err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24"} {
			if err = q.answerRange(netip.MustParsePrefix(cidr), f.wall); err != nil {
				return err
			}
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if !f.l.netblockFull.until.IsZero() {
		t.Fatal("rolled back verification published a full table")
	}
	if bits, _ := f.metaFeatures(); bits&featureNetblock != 0 || f.db.HasBucket(admissionNetblockBucket) {
		t.Fatal("rolled back verification left the table or feature bit")
	}
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.wantNetblock("after rollback", "203.0.113.0/24", "203.0.113.1")
}

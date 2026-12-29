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

// Verified address blocks count toward their source range, mail login
// spray blocks included. A block central intelligence alone placed and a
// block of a listed C2 server do not.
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
	f.wantNetblock("an IPv4 range", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.5")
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
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|unknownLedgerFeature))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureNetblock))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("a netblock table without its bit: %v, want a corrupt record", err)
	}
}

// The local arrival that claims a verified central-only block is its local
// reason, so a mail login spray claim and a scan claim both count.
func TestNetblockLocalClaimCountsByItsArrival(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	for _, addr := range []string{"203.0.113.1", "203.0.113.2"} {
		res := f.arrive(f.centralArrivalOf(addr, "central-"+addr))[0]
		if res.Err != nil || !res.Created {
			t.Fatalf("central arrival = %+v", res)
		}
		f.verifiedID(res.Candidate, time.Hour)
	}
	f.tickAt(f.wall.Add(time.Minute))
	spray := f.arrival(evidenceSpec{target: "203.0.113.1", cursor: "spray-1"})
	spray.Request.PreviewTTL = time.Hour
	scan := f.arrival(evidenceSpec{target: "203.0.113.2", cursor: "scan-2"})
	for _, res := range f.arrive(spray, scan) {
		if res.Claimed == nil {
			t.Fatalf("local arrival = %+v, want a claim", res)
		}
	}
	f.wantNetblock("claims", "203.0.113.0/24", "203.0.113.1", "203.0.113.2")

	third := f.sprayRequest("203.0.113.3")
	f.verifiedReq(third, time.Hour)
	got := f.netblockRanges()
	if len(got) != 1 || !got[0].Preview || got[0].Key.Target.Key() != "net:203.0.113.0/24" ||
		!slices.Equal(got[0].Roots, []admission.EvidenceID{third.Primary}) {
		t.Fatalf("ranges = %+v, want one preview on the spray block's evidence", got)
	}
}

// A block whose entry is central never counts at its verification, even
// after a local claim, a spray or a scan, cleared its mark before the
// outcome, on the found and the expired-slot paths. So does a local
// preview a central request upgraded. A local block still counts.
func TestNetblockCentralEntryNeverCountsAtVerification(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	claim := func(req admission.CandidateRequest) {
		t.Helper()
		if c, _, err := f.l.Enqueue(req); err != nil || c.Central != 0 || c.Entry != admission.EntryCentral {
			t.Fatalf("local claim = %+v, %v; want the mark cleared on a central entry", c, err)
		}
	}
	_, queued := f.enqueue(f.centralRequest("203.0.113.1", "central-1"))
	claim(f.sprayRequest("203.0.113.1"))
	f.verifiedID(queued, time.Hour)

	// An applying block's roots are frozen, so ingress makes this claim.
	f.begin()
	central := f.arrive(f.centralArrivalOf("203.0.113.2", "central-2"))[0]
	if central.Err != nil || !central.Created {
		t.Fatalf("central arrival = %+v", central)
	}
	_, a, _, err := f.l.Reserve(central.Candidate, admission.LaneGeneral, f.wall.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, granted, err := f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	f.arrive(f.arrival(evidenceSpec{target: "203.0.113.2", cursor: "scan-2"}))
	if c := f.candidateOf(central.Candidate); c.Central != 0 || c.Entry != admission.EntryCentral || c.State == admission.StateVerified {
		t.Fatalf("applying claim = %+v; want the mark cleared before the outcome", c)
	}
	f.tickAt(a.ExpiresAt)
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		t.Fatalf("finish after expiry = %+v, %v", c, err)
	}

	preview := f.request("203.0.113.3", f.published(evidenceSpec{target: "203.0.113.3", cursor: "local-3"}))
	preview.Preview = true
	_, upgraded := f.enqueue(preview)
	if c, _, err := f.l.Enqueue(f.centralRequest("203.0.113.3", "central-3")); err != nil || c.Central != 0 || c.Entry != admission.EntryCentral || c.Preview {
		t.Fatalf("upgrade = %+v, %v; want an executable central entry without the mark", c, err)
	}
	f.verifiedID(upgraded, time.Hour)
	f.wantNetblock("central entries", "203.0.113.0/24")

	f.verifiedWith("203.0.113.4", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a local block", "203.0.113.0/24", "203.0.113.4")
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

func TestNetblockTableEvictsStaleRecords(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 2
	t.Cleanup(func() { netblockRecordLimit = prev })
	for _, addr := range []string{"203.0.113.1", "198.51.100.1", "192.0.2.1"} {
		f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
		f.tickAt(f.wall.Add(time.Minute))
	}
	if r, found := f.netblockRecord("203.0.113.0/24"); found {
		t.Fatalf("a full table kept its weakest record %+v", r)
	}
	f.wantNetblock("a full table", "192.0.2.0/24", "192.0.2.1")
	f.verifiedWith("192.0.2.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("an existing range", "192.0.2.0/24", "192.0.2.1", "192.0.2.2")
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionNetblockBucket)).Put([]byte("198.51.100.0/24"), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if r, found := f.netblockRecord("198.51.100.0/24"); found {
		t.Fatalf("a damaged record decoded as %+v", r)
	}
	f.tickAt(f.wall.Add(admission.HistoryRetention))
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("after the history passed", "203.0.113.0/24", "203.0.113.2")
	if keys := f.netblockKeys(); !slices.Equal(keys, []string{"203.0.113.0/24"}) {
		t.Errorf("table holds %v, want the stale and damaged records gone", keys)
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

// One scan makes room for a tenth of the limit: the new ranges after it
// evict nothing until the table is full again.
func TestNetblockFullTableEvictsInBatches(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 40
	t.Cleanup(func() { netblockRecordLimit = prev })
	row := func(i int) netblockRow {
		return netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), oneMember(fmt.Sprintf("2001:db8:%x::1", i), f.wall.Add(time.Duration(i-100)*time.Minute))}
	}
	var rows []netblockRow
	for i := range 40 {
		rows = append(rows, row(i))
	}
	f.putNetblocks(rows...)
	var sizes []int
	for i := 40; i < 45; i++ {
		f.putNetblocks(row(i))
		sizes = append(sizes, len(f.netblockKeys()))
	}
	if want := []int{37, 38, 39, 40, 37}; !slices.Equal(sizes, want) {
		t.Fatalf("table sizes after each new range = %v, want %v", sizes, want)
	}
	var want []string
	for i := 8; i < 45; i++ {
		want = append(want, row(i).cidr)
	}
	slices.Sort(want)
	if keys := f.netblockKeys(); !slices.Equal(keys, want) {
		t.Fatalf("table holds %v, want the eight oldest ranges evicted", keys)
	}
}

// Among records without a range mark, a full table evicts the fewest
// blocks inside the window first, then the earliest expiry. A range with
// more blocks outlives single blocks that expire later.
func TestNetblockFullTableEvictsTheWeakest(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 20
	t.Cleanup(func() { netblockRecordLimit = prev })
	old := f.wall.Add(-3 * time.Hour)
	rows := []netblockRow{
		{"2001:db8:1::/64", admission.NetblockRecord{Members: []admission.NetblockMember{
			{Addr: netip.MustParseAddr("2001:db8:1::3"), Verified: old.Add(2 * time.Second)},
			{Addr: netip.MustParseAddr("2001:db8:1::2"), Verified: old.Add(time.Second)},
			{Addr: netip.MustParseAddr("2001:db8:1::1"), Verified: old},
		}}},
	}
	for i := 2; i < 21; i++ {
		rows = append(rows, netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), oneMember(fmt.Sprintf("2001:db8:%x::1", i), f.wall.Add(time.Duration(i-120)*time.Minute))})
	}
	f.putNetblocks(rows...)
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.wantNetblock("a new range in a full table", "192.0.2.0/24", "192.0.2.1")
	keys := f.netblockKeys()
	for _, gone := range []string{"2001:db8:2::/64", "2001:db8:3::/64"} {
		if slices.Contains(keys, gone) {
			t.Errorf("weak record %s survived", gone)
		}
	}
	if len(keys) != 19 {
		t.Errorf("table holds %d records, want 19", len(keys))
	}
	f.wantNetblock("the strongest range", "2001:db8:1::/64", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3")
}

// A full table ranks records by their blocks inside the window, not by
// every block still in the history. A record whose extra blocks fell out
// of the window is weaker than one with more blocks inside it.
func TestNetblockFullTableRanksBlocksInsideTheWindow(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: 24 * time.Hour})
	prev := netblockRecordLimit
	netblockRecordLimit = 2
	t.Cleanup(func() { netblockRecordLimit = prev })
	fresh, old := f.wall.Add(-time.Hour), f.wall.Add(-48*time.Hour)
	member := func(addr string, at time.Time) admission.NetblockMember {
		return admission.NetblockMember{Addr: netip.MustParseAddr(addr), Verified: at}
	}
	// The weaker record sorts after the stronger one, so neither an equal
	// rank nor counting every member can pass by the key order.
	f.putNetblocks(
		netblockRow{"2001:db8:2::/64", admission.NetblockRecord{Members: []admission.NetblockMember{
			member("2001:db8:2::1", fresh),
			member("2001:db8:2::2", old),
			member("2001:db8:2::3", old.Add(-time.Second)),
		}}},
		netblockRow{"2001:db8:1::/64", admission.NetblockRecord{Members: []admission.NetblockMember{
			member("2001:db8:1::1", fresh),
			member("2001:db8:1::2", fresh.Add(-time.Second)),
		}}},
	)
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	if keys, want := f.netblockKeys(), []string{"192.0.2.0/24", "2001:db8:1::/64"}; !slices.Equal(keys, want) {
		t.Fatalf("table holds %v, want %v: the record with one block inside the window evicted", keys, want)
	}
}

// Updating the weakest record in a full table must not start a batch
// eviction. With two slots per batch, reinserting it would still lose
// another key.
func TestNetblockFullTableUpdatesKeepEveryKey(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 20
	t.Cleanup(func() { netblockRecordLimit = prev })
	const cidr = "192.0.2.0/24"
	rows := []netblockRow{{cidr, oneMember("192.0.2.1", f.wall.Add(-time.Hour))}}
	for i := 1; i < netblockRecordLimit; i++ {
		rows = append(rows, netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), admission.NetblockRecord{Answered: f.wall}})
	}
	f.putNetblocks(rows...)
	before := f.netblockKeys()
	if len(before) != netblockRecordLimit {
		t.Fatalf("got %d records, want a full table", len(before))
	}
	f.verifiedWith("192.0.2.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("updated range", cidr, "192.0.2.1", "192.0.2.2")
	if got := f.netblockKeys(); !slices.Equal(got, before) {
		t.Fatalf("updating a member changed keys from %v to %v", before, got)
	}
	f.verifiedRange(cidr, "192.0.2.7", admission.SeverityHigh, time.Hour)
	if r, found := f.netblockRecord(cidr); !found || !r.Answered.Equal(f.wall) || len(r.Members) != 0 {
		t.Fatalf("range update left %+v, want only the range mark", r)
	}
	if got := f.netblockKeys(); !slices.Equal(got, before) {
		t.Fatalf("answering a range changed keys from %v to %v", before, got)
	}
}

// A record holding an unexpired range mark outranks every record without
// one, even with no blocks and the earliest expiry. A mark at or past
// the history boundary ranks as none.
func TestNetblockFullTableKeepsRangeMarks(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 4
	t.Cleanup(func() { netblockRecordLimit = prev })
	expiredMark := oneMember("2001:db8:1::1", f.wall.Add(-2*time.Hour))
	expiredMark.Answered = f.wall.Add(-admission.HistoryRetention - time.Hour)
	boundary := oneMember("2001:db8:2::1", f.wall.Add(-time.Hour))
	boundary.Answered = f.wall.Add(-admission.HistoryRetention)
	f.putNetblocks(
		netblockRow{"2001:db8::/64", admission.NetblockRecord{Answered: f.wall.Add(-admission.HistoryRetention + time.Hour)}},
		netblockRow{"2001:db8:1::/64", expiredMark},
		netblockRow{"2001:db8:2::/64", boundary},
		netblockRow{"2001:db8:3::/64", oneMember("2001:db8:3::1", f.wall.Add(-time.Minute))},
	)
	f.putNetblocks(netblockRow{"2001:db8:4::/64", oneMember("2001:db8:4::1", f.wall)})
	if keys, want := f.netblockKeys(), []string{"2001:db8:2::/64", "2001:db8:3::/64", "2001:db8:4::/64", "2001:db8::/64"}; !slices.Equal(keys, want) {
		t.Fatalf("table holds %v, want %v", keys, want)
	}
	f.putNetblocks(netblockRow{"2001:db8:5::/64", oneMember("2001:db8:5::1", f.wall)})
	if keys, want := f.netblockKeys(), []string{"2001:db8:3::/64", "2001:db8:4::/64", "2001:db8:5::/64", "2001:db8::/64"}; !slices.Equal(keys, want) {
		t.Fatalf("table holds %v, want %v", keys, want)
	}
}

// When every record is marked, members outside the window do not count.
// Equal expiries break by key bytes, so "10" goes before "2".
func TestNetblockFullTableOrdersMarkedRecords(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: time.Hour})
	prev := netblockRecordLimit
	netblockRecordLimit = 4
	t.Cleanup(func() { netblockRecordLimit = prev })
	marked := func(i int, age time.Duration) netblockRow {
		r := oneMember(fmt.Sprintf("2001:db8:%x::1", i), f.wall.Add(-age))
		r.Answered = f.wall.Add(-2 * time.Hour)
		return netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), r}
	}
	f.putNetblocks(
		marked(0x10, time.Hour),
		marked(2, time.Hour),
		netblockRow{"2001:db8:1::/64", admission.NetblockRecord{Answered: f.wall}},
		marked(3, time.Minute),
	)
	insert := func(row netblockRow, want ...string) {
		t.Helper()
		f.putNetblocks(row)
		if got := f.netblockKeys(); !slices.Equal(got, want) {
			t.Fatalf("after inserting %s got %v, want %v", row.cidr, got, want)
		}
	}
	insert(marked(4, 0), "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64", "2001:db8:4::/64")
	insert(marked(5, 0), "2001:db8:1::/64", "2001:db8:3::/64", "2001:db8:4::/64", "2001:db8:5::/64")
	// Even an unmarked arrival gets a slot when all residents are marked.
	insert(netblockRow{"2001:db8:6::/64", oneMember("2001:db8:6::1", f.wall)},
		"2001:db8:3::/64", "2001:db8:4::/64", "2001:db8:5::/64", "2001:db8:6::/64")
}

// A range mark survives a full table's eviction, so a local claim of a
// block verified before the range, delayed past the eviction and a
// restart, still does not count. Single blocks go first.
func TestNetblockEvictionKeepsEarlierBlocksAnswered(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 20
	t.Cleanup(func() { netblockRecordLimit = prev })
	f.begin()
	const cidr = "203.0.113.0/24"
	const addr = "203.0.113.1"
	res := f.arrive(f.centralArrivalOf(addr, "central"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, 3*time.Hour)
	f.tickAt(f.wall.Add(time.Minute))
	answered := f.wall
	_, a := f.verifiedRange(cidr, "203.0.113.7", admission.SeverityHigh, time.Hour)
	f.ackAll()
	f.tickAt(a.ExpiresAt)
	// The mark-only record has the fewest blocks of a full table.
	var rows []netblockRow
	for i := range 19 {
		rows = append(rows, netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), oneMember(fmt.Sprintf("2001:db8:%x::1", i), f.wall)})
	}
	f.putNetblocks(rows...)
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	if keys := f.netblockKeys(); !slices.Contains(keys, cidr) || !slices.Contains(keys, "192.0.2.0/24") || len(keys) != 19 {
		t.Fatalf("after eviction = %v, want the range mark and the new prefix kept", keys)
	}
	f.reopen()
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	if got := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local"}))[0]; got.Claimed == nil {
		t.Fatalf("local arrival = %+v, want a claim", got)
	}
	f.wantNetblock("already answered", cidr)
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	f.wantNetblock("new verification", cidr, "203.0.113.2")
	if r, _ := f.netblockRecord(cidr); !r.Answered.Equal(answered) {
		t.Fatalf("kept answer = %v, want %v", r.Answered, answered)
	}
}

// Records that expire one at a time still cost one pass per tenth of the
// limit: the pass frees that much room, and an insert below the limit
// decodes nothing.
func TestNetblockStaggeredExpiryWork(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	const limit, batch = 128, 12
	netblockRecordLimit = limit
	t.Cleanup(func() { netblockRecordLimit = prev })
	row := func(i int, at time.Time) netblockRow {
		return netblockRow{fmt.Sprintf("2001:db8:%x::/64", i), oneMember(fmt.Sprintf("2001:db8:%x::1", i), at)}
	}
	var rows []netblockRow
	for i := range netblockRecordLimit {
		rows = append(rows, row(i, f.wall.Add(-admission.HistoryRetention+time.Duration(i)*time.Minute)))
	}
	f.putNetblocks(rows...)
	f.putNetblocks(row(limit, f.wall))
	const kept = limit - batch + 1
	if n := len(f.netblockKeys()); n != kept {
		t.Fatalf("first pass left %d records, want %d", n, kept)
	}
	// Keep queue setup and commit out of the allocation budget. The first
	// insert and AllocsPerRun's warm-up each use one slot in the batch.
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		next := limit + 1
		allocs := testing.AllocsPerRun(batch-2, func() {
			q.now = q.now.Add(time.Minute)
			r := row(next, q.now)
			if err := q.putNetblock(netip.MustParsePrefix(r.cidr), r.r); err != nil {
				t.Fatal(err)
			}
			next++
		})
		if allocs >= limit {
			t.Errorf("an insert below the limit allocated %.0f times for %d records", allocs, limit)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.netblockKeys()); n != limit {
		t.Fatalf("after %d inserts got %d records, want %d", batch, n, limit)
	}
	f.wall = f.wall.Add(batch * time.Minute)
	f.putNetblocks(row(limit+batch, f.wall))
	if n := len(f.netblockKeys()); n != kept {
		t.Fatalf("the next pass left %d records, want %d", n, kept)
	}
}

type netblockRow struct {
	cidr string
	r    admission.NetblockRecord
}

func oneMember(addr string, at time.Time) admission.NetblockRecord {
	return admission.NetblockRecord{Members: []admission.NetblockMember{{Addr: netip.MustParseAddr(addr), Verified: at}}}
}

// putNetblocks stores rows in order, in one transaction.
func (f *ledgerFixture) putNetblocks(rows ...netblockRow) {
	f.t.Helper()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err = q.putNetblock(netip.MustParsePrefix(row.cidr), row.r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
}

// netblockKeys lists the table's keys in order.
func (f *ledgerFixture) netblockKeys() []string {
	f.t.Helper()
	var keys []string
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionNetblockBucket)).ForEach(func(k, _ []byte) error {
			keys = append(keys, string(k))
			return nil
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(keys)
	return keys
}

// A record stored under another range's key is misplaced: a full table
// deletes it before any live record.
func TestNetblockFullTableAfterDamage(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	prev := netblockRecordLimit
	netblockRecordLimit = 2
	t.Cleanup(func() { netblockRecordLimit = prev })
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(admissionNetblockBucket))
		return b.Put([]byte("198.51.100.0/24"), b.Get([]byte("192.0.2.0/24")))
	}); err != nil {
		t.Fatal(err)
	}
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.wantNetblock("new record", "203.0.113.0/24", "203.0.113.1")
	f.wantNetblock("kept live record", "192.0.2.0/24", "192.0.2.1")
	if keys := f.netblockKeys(); slices.Contains(keys, "198.51.100.0/24") {
		t.Errorf("table holds %v, want the misplaced record gone", keys)
	}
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
	if bits, _ := f.metaFeatures(); bits&featureNetblock != 0 || f.db.HasBucket(admissionNetblockBucket) {
		t.Fatal("rolled back verification left the table or feature bit")
	}
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.wantNetblock("after rollback", "203.0.113.0/24", "203.0.113.1")
	f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	if keys := f.netblockKeys(); !slices.Equal(keys, []string{"192.0.2.0/24"}) {
		t.Fatalf("one-slot table holds %v, want only the new range", keys)
	}
}

// netblockRanges are the stored candidates of the netblock entry.
func (f *ledgerFixture) netblockRanges() []admission.Candidate {
	f.t.Helper()
	var out []admission.Candidate
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionCandidatesBucket)).ForEach(func(k, _ []byte) error {
			c, err := loadCandidate(tx, admission.CandidateID(k))
			if err == nil && c.Entry == admission.EntryNetblock {
				out = append(out, c)
			}
			return err
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// The verified block that brings its source range to the threshold queues
// one netblock range on that /24 or /64, resting on the block's freshest
// root. Admission only previews it unless the rule executes.
func TestNetblockQueuesRangeAtThreshold(t *testing.T) {
	for _, execute := range []bool{false, true} {
		f := liveLedgerFixture(t)
		rule := netblockOn(3)
		rule.Execute = execute
		f.l.SetNetblockPolicy(rule)
		f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
		f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
		if got := f.netblockRanges(); len(got) != 0 {
			t.Fatalf("two blocks queued %+v", got)
		}
		older := f.published(evidenceSpec{target: "203.0.113.3", cursor: "older", age: 10 * time.Minute, finding: "00000000000000a1"})
		fresher := f.published(evidenceSpec{target: "203.0.113.3", cursor: "fresher", finding: "00000000000000a2"})
		f.verifiedReq(f.request("203.0.113.3", older, fresher), time.Hour)
		got := f.netblockRanges()
		if len(got) != 1 {
			t.Fatalf("execute %v: ranges = %+v, want one", execute, got)
		}
		c := got[0]
		if c.Key.Kind != admission.KindBlockSubnet || c.Key.Target.Key() != "net:203.0.113.0/24" || c.State != admission.StateQueued ||
			c.Preview == execute || !slices.Equal(c.Roots, []admission.EvidenceID{fresher}) || c.FindingID != "00000000000000a2" {
			t.Fatalf("execute %v: range = %+v", execute, c)
		}
	}
}

// One netblock range per source range: no later verified block queues
// another while it is queued, reserved or in force, nor while a wider
// range covers the source range. Once it has expired, the next block may.
func TestNetblockOneCandidatePerPrefix(t *testing.T) {
	f := liveLedgerFixture(t)
	rule := netblockOn(3)
	rule.Execute = true
	f.l.SetNetblockPolicy(rule)
	n := 0
	verify := func(blocks int) {
		t.Helper()
		for range blocks {
			n++
			f.verifiedWith(fmt.Sprintf("203.0.113.%d", n), admission.SeverityHigh, time.Hour)
		}
	}
	verify(3)
	first := f.netblockRanges()
	if len(first) != 1 {
		t.Fatalf("ranges = %+v, want one", first)
	}
	id, _ := first[0].ID()
	wantOne := func(what string) {
		t.Helper()
		if got := f.netblockRanges(); len(got) != 1 || !slices.Equal(got[0].Roots, first[0].Roots) {
			t.Fatalf("%s: ranges = %+v", what, got)
		}
	}
	verify(1)
	wantOne("queued")
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	verify(1)
	wantOne("reserved")
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		t.Fatalf("range finish = %+v, %v", c, err)
	}
	// Blocks verified with the range are answered by it.
	f.tickAt(f.wall.Add(time.Minute))
	verify(3)
	f.wantNetblock("after the range", "203.0.113.0/24", "203.0.113.6", "203.0.113.7", "203.0.113.8")
	wantOne("in force")
	f.tickAt(f.wall.Add(2 * time.Hour))
	verify(1)
	if got := f.netblockRanges(); len(got) != 2 {
		t.Fatalf("after the range expired: ranges = %+v, want a second", got)
	}

	f = liveLedgerFixture(t)
	f.l.SetNetblockPolicy(rule)
	_, wide := f.rangeQueued("2001:db8::/48", "2001:db8:0:1::c8", admission.SeverityHigh)
	verify6 := func(addrs ...string) {
		t.Helper()
		for _, addr := range addrs {
			f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
		}
	}
	verify6("2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:1::3")
	f.wantNetblock("under a queued wider range", "2001:db8:0:1::/64", "2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:1::3")
	if got := f.netblockRanges(); len(got) != 0 {
		t.Fatalf("a queued wider range: ranges = %+v", got)
	}
	f.verifiedID(wide, time.Hour)
	verify6("2001:db8:0:1::4")
	if got := f.netblockRanges(); len(got) != 0 {
		t.Fatalf("a wider range in force: ranges = %+v", got)
	}
}

// A netblock range rests on the count it was derived from. A reservation,
// and the ending of a live preview, refuse it as disabled while its source
// range counts fewer blocks than the threshold or the rule is off, and
// allow it again once the count is back.
func TestNetblockRangeNeedsItsCount(t *testing.T) {
	for _, execute := range []bool{false, true} {
		f := liveLedgerFixture(t)
		rule := netblockOn(3)
		rule.Execute = execute
		f.l.SetNetblockPolicy(rule)
		for _, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
			f.verifiedWith(addr, admission.SeverityHigh, time.Hour)
		}
		ranges := f.netblockRanges()
		if len(ranges) != 1 {
			t.Fatalf("ranges = %+v, want one", ranges)
		}
		id, _ := ranges[0].ID()
		serve := func() error {
			if execute {
				_, _, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
				return err
			}
			_, _, err := f.l.EndDryRun(id)
			return err
		}
		raised := rule
		raised.Threshold = 4
		for name, p := range map[string]admission.NetblockPolicy{"a raised threshold": raised, "the rule off": {}} {
			f.l.SetNetblockPolicy(p)
			wantLedgerReason(t, fmt.Sprintf("execute %v, %s", execute, name), serve(), admission.ReasonDisabled)
		}
		if c := f.candidateOf(id); c.State != admission.StateQueued {
			t.Fatalf("execute %v: a refusal changed the range: %+v", execute, c)
		}
		f.l.SetNetblockPolicy(rule)
		if err := serve(); err != nil {
			t.Fatalf("execute %v: the count is back: %v", execute, err)
		}
	}
}

// A local claim that brings a source range to the threshold queues its
// range, resting on the claiming arrival's evidence. The central-only
// block alone counts nothing and queues nothing.
func TestNetblockLocalClaimQueuesRange(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.begin()
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	res := f.arrive(f.centralArrivalOf("203.0.113.3", "central-3"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	f.verifiedID(res.Candidate, time.Hour)
	if got := f.netblockRanges(); len(got) != 0 {
		t.Fatalf("a central-only block queued %+v", got)
	}
	f.tickAt(f.wall.Add(time.Minute))
	claim := f.arrival(evidenceSpec{target: "203.0.113.3", cursor: "claim-3", finding: "00000000000000c3"})
	if res = f.arrive(claim)[0]; res.Claimed == nil {
		t.Fatalf("local arrival = %+v, want a claim", res)
	}
	got := f.netblockRanges()
	if len(got) != 1 || got[0].Key.Target.Key() != "net:203.0.113.0/24" || !slices.Equal(got[0].Roots, []admission.EvidenceID{claim.Evidence.ID()}) {
		t.Fatalf("ranges = %+v, want one on the claim's evidence", got)
	}
}

// A range the ledger refuses to queue costs the block that reached the
// threshold nothing: its outcome commits and still counts.
func TestNetblockRefusedRangeKeepsTheBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetNetblockPolicy(netblockOn(3))
	f.verifiedWith("203.0.113.1", admission.SeverityHigh, time.Hour)
	f.verifiedWith("203.0.113.2", admission.SeverityHigh, time.Hour)
	_, a, _, err := f.l.Reserve(f.queuedBy("203.0.113.3", admission.SeverityHigh, f.owner("alice")), admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	// The root names an account retired before the outcome arrives.
	f.refresh([]string{"bob"}, nil)
	if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
		t.Fatalf("finish = %+v, %v", c, err)
	}
	f.wantNetblock("the block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3")
	if got := f.netblockRanges(); len(got) != 0 {
		t.Fatalf("ranges = %+v, want none", got)
	}
}

// Deriving a range is best effort. A record the derivation cannot read
// holds the prefix: the block that reached the threshold still commits and
// counts, and no range is queued.
func TestNetblockDamageHoldsTheRange(t *testing.T) {
	entry := mustEntry(t)
	for name, damage := range map[string]func(*bolt.Tx, admission.AttemptRecord) error{
		"an effect record": func(tx *bolt.Tx, a admission.AttemptRecord) error {
			key, err := admission.EffectRecordKey(a.Attempt.ID, a.ExpiresAt.Add(1000*time.Hour))
			if err != nil {
				return err
			}
			return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, []byte("damaged"))
		},
		"a queue entry": func(tx *bolt.Tx, _ admission.AttemptRecord) error {
			return tx.Bucket([]byte(admissionQueueBucket)).Put([]byte("cand_ffffffffffffffffffffffffffffffff"), entry)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			a := f.executingNetblockMember()
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return damage(tx, a) }); err != nil {
				t.Fatal(err)
			}
			if c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil || c.State != admission.StateVerified {
				t.Fatalf("finish = %+v, %v", c, err)
			}
			f.wantNetblock("the block", "203.0.113.0/24", "203.0.113.1", "203.0.113.2", "203.0.113.3")
			if got := f.netblockRanges(); len(got) != 0 {
				t.Fatalf("ranges = %+v, want none", got)
			}
			status := f.l.Status()
			if name == "a queue entry" {
				_, err := f.l.HasChargedWork()
				if status.Queue.Error == "" || !isCorrupt(err) {
					t.Fatalf("queue damage hidden from status or scheduling: %q, %v", status.Queue.Error, err)
				}
			} else {
				err := f.db.bolt.View(func(tx *bolt.Tx) error {
					_, _, err := victimPool(tx, f.wall, nil, nil)
					return err
				})
				if status.Effects.Error == "" || !isCorrupt(err) {
					t.Fatalf("effect damage hidden from status or capacity: %q, %v", status.Effects.Error, err)
				}
			}
		})
	}
}

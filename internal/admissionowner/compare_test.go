package admissionowner

import (
	"errors"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

// actionSink captures the owner's durable action log writes.
type actionSink struct {
	mu   sync.Mutex
	recs []actionlog.Record
	fail error
}

func (s *actionSink) write(rs []actionlog.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.recs = append(s.recs, rs...)
	return nil
}

func (s *actionSink) previews() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.recs {
		switch {
		case r.Count == 0:
		case r.Op != "respond.block_ip" || r.Target != "" || r.FindingID != "" || r.ActionID != "":
			out = append(out, "malformed summary "+r.Op+" "+r.Target)
		default:
			out = append(out, r.Timestamp.UTC().Format(time.RFC3339)+" "+r.Action+" "+r.Reason+" "+r.ActorDetail+" "+string(r.Result)+" "+r.Error+" "+strconv.FormatUint(r.Count, 10))
		}
	}
	sort.Strings(out)
	return out
}

// The owner counts every decision the new path makes on a
// response by entry, check and kind, and writes one row per count each
// hour to the action log, so the operator can set them against
// the legacy path's actions.
func TestOwnerWritesHourlyDecisionCounts(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	opts := respondOptions(f)
	opts.WriteAudit = sink.write
	o := f.start(opts)
	for _, cursor := range []string{"offset=1", "offset=2"} {
		e, err := mintFinding(o, sshFinding(f.host.now(), cursor, alert.High))
		if err != nil {
			t.Fatal(err)
		}
		if err = o.Respond(admission.KindBlockIP, targetOf(e), e, 0); err != nil {
			t.Fatal(err)
		}
	}
	bad := sshFinding(f.host.now(), "offset=3", alert.Critical)
	bad.Observation = alert.Observation{}
	_, err := mintFinding(o, bad)
	o.Refuse(admission.KindBlockIP, bad, admission.EntryIncident, err)
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	if err = o.do(func() error { o.schedule(); return nil }); err != nil {
		t.Fatal(err)
	}
	if got := sink.previews(); len(got) != 0 {
		t.Fatalf("counts written before the hour ended: %v", got)
	}
	f.host.advance(time.Hour)
	if err = o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"2026-10-04T13:00:00Z block_ip unknown incident refused attribution 1",
		"2026-10-04T13:00:00Z block_ip unknown scan coalesced  1",
		"2026-10-04T13:00:00Z block_ip unknown scan observe  1",
		"2026-10-04T13:00:00Z block_ip unknown scan queued  1",
	}
	if got := sink.previews(); !equalStrings(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
}

// A failed write keeps the counts for the next tick, and a clean stop writes
// the hour in progress.
func TestOwnerKeepsDecisionCountsUntilWritten(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{fail: errors.New("disk full")}
	opts := respondOptions(f)
	opts.WriteAudit = sink.write
	o := f.start(opts)
	bad := sshFinding(f.host.now(), "offset=1", alert.High)
	bad.Observation = alert.Observation{}
	_, mintErr := mintFinding(o, bad)
	o.Refuse(admission.KindChallenge, bad, 0, mintErr)
	f.host.advance(time.Hour)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	sink.fail = nil
	sink.mu.Unlock()
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	if got := sink.previews(); len(got) != 1 || got[0] != "2026-10-04T13:00:00Z challenge unknown scan refused attribution 1" {
		t.Fatalf("rows after a failed write = %q", got)
	}
	o.Refuse(admission.KindChallenge, bad, 0, mintErr)
	o.Stop()
	if got := sink.previews(); len(got) != 2 || got[1] != "2026-10-04T14:00:00Z challenge unknown scan refused attribution 1" {
		t.Fatalf("rows after a stop = %q", got)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A funnel can cross the hour before the owner ticks. Those decisions
// belong to their new hour, and malformed checks share one fixed key.
func TestDecisionCountsRollBeforeTheOwnerTick(t *testing.T) {
	var c comparison
	at := time.Date(2026, 9, 8, 10, 59, 59, 0, time.UTC)
	key := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionRefused, reason: admission.ReasonAttribution}
	c.addAt(key, at)
	c.addAt(key, at.Add(time.Second))
	rows, through := c.take(at.Add(time.Second), false)
	if len(rows) != 1 || rows[0].Count != 1 || rows[0].Timestamp != at.Truncate(time.Hour).Add(time.Hour) || rows[0].Reason != "pam_bruteforce" {
		t.Fatalf("closed hour = %+v", rows)
	}
	c.written(through)
	for _, check := range []string{"", "not_registered", "other_unregistered"} {
		key.check = check
		c.addAt(key, at.Add(time.Second))
	}
	rows, _ = c.take(at.Add(2*time.Second), true)
	if len(rows) != 2 {
		t.Fatalf("unbounded or missing check keys: %+v", rows)
	}
	counts := map[string]uint64{}
	for _, r := range rows {
		counts[r.Reason] = r.Count
	}
	if counts["pam_bruteforce"] != 1 || counts["unknown"] != 3 {
		t.Fatalf("new hour counts = %v", counts)
	}
}

func TestDecisionCountsRetainTheNewestBoundedRows(t *testing.T) {
	var c comparison
	at := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	key := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionQueued}
	for i := range maxUnwrittenRows + 2 {
		c.addAt(key, at.Add(time.Duration(i)*time.Hour))
	}
	rows, _ := c.take(at.Add(time.Duration(maxUnwrittenRows+2)*time.Hour), true)
	if len(rows) != maxUnwrittenRows || rows[0].Timestamp != at.Add(3*time.Hour) || rows[len(rows)-1].Timestamp != at.Add(time.Duration(maxUnwrittenRows+2)*time.Hour) {
		t.Fatalf("retention: %d rows, first %v, last %v", len(rows), rows[0].Timestamp, rows[len(rows)-1].Timestamp)
	}
	// Closing an older ledger hour after a wall-time refusal cannot evict
	// the newer rows simply because it was appended last.
	c.start = at
	c.counts = map[compareKey]uint64{key: 1}
	rows, _ = c.take(at, true)
	if len(rows) != maxUnwrittenRows || rows[0].Timestamp != at.Add(3*time.Hour) {
		t.Fatalf("backdated batch displaced newer rows: %d %v", len(rows), rows[0].Timestamp)
	}
	// A late ledger refusal joins the same retention: as the oldest row it
	// is the one discarded; dated within the retained hours, it displaces
	// the oldest retained row instead.
	c.addAt(key, at.Add(time.Duration(maxUnwrittenRows+3)*time.Hour))
	refused := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionRefused, reason: admission.ReasonStale}
	dropped := c.droppedRows()
	c.addLedgerDecisionAt(refused, at.Add(30*time.Minute))
	rows, _ = c.take(at.Add(time.Duration(maxUnwrittenRows+3)*time.Hour), false)
	if c.droppedRows() != dropped+1 || len(rows) != maxUnwrittenRows || rows[0].Timestamp != at.Add(3*time.Hour) {
		t.Fatalf("an older late row: dropped %d (was %d), %d rows from %v", c.droppedRows(), dropped, len(rows), rows[0].Timestamp)
	}
	c.addLedgerDecisionAt(refused, at.Add(5*time.Hour+30*time.Minute))
	rows, _ = c.take(at.Add(time.Duration(maxUnwrittenRows+3)*time.Hour), false)
	late := 0
	for _, r := range rows {
		if r.Result == actionlog.Refused && r.Timestamp.Equal(at.Add(6*time.Hour)) {
			late++
		}
	}
	if c.droppedRows() != dropped+2 || len(rows) != maxUnwrittenRows || rows[0].Timestamp != at.Add(4*time.Hour) || late != 1 {
		t.Fatalf("a retained late row: dropped %d (was %d), %d rows from %v, late rows %d", c.droppedRows(), dropped, len(rows), rows[0].Timestamp, late)
	}
}

// A ledger refusal dated in an hour the comparison already closed keeps
// that hour as its own row. Acknowledging a batch taken before it arrived
// cannot remove it, and once written it is never written again.
func TestComparisonLateLedgerRefusalSurvivesAck(t *testing.T) {
	var c comparison
	h := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	queued := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionQueued}
	refused := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionRefused,
		reason: admission.ReasonAttribution, cause: admission.CauseTargetMismatch}
	c.addAt(queued, h.Add(10*time.Minute))
	c.addAt(queued, h.Add(time.Hour+10*time.Minute))
	batch, through := c.take(h.Add(time.Hour+20*time.Minute), false)
	if len(batch) != 1 || !batch[0].Timestamp.Equal(h.Add(time.Hour)) || batch[0].Result != actionlog.Result(decisionQueued) {
		t.Fatalf("first batch %+v, want hour h's queued row", batch)
	}
	c.addLedgerDecisionAt(refused, h.Add(20*time.Minute))
	c.written(through)
	rows, through := c.take(h.Add(time.Hour+30*time.Minute), false)
	if len(rows) != 1 || !rows[0].Timestamp.Equal(h.Add(time.Hour)) || rows[0].Result != actionlog.Refused || rows[0].Count != 1 ||
		rows[0].Error != "attribution" || rows[0].Cause != "target_mismatch" {
		t.Fatalf("after acknowledging the old batch: %+v, want the late refusal in hour h", rows)
	}
	c.written(through)
	if rows, _ = c.take(h.Add(time.Hour+40*time.Minute), false); len(rows) != 0 {
		t.Fatalf("written late row came back: %+v", rows)
	}
	// The open hour keeps counting normally.
	if rows, _ = c.take(h.Add(2*time.Hour), false); len(rows) != 1 || !rows[0].Timestamp.Equal(h.Add(2*time.Hour)) || rows[0].Result != actionlog.Result(decisionQueued) {
		t.Fatalf("open hour rows %+v", rows)
	}
}

func TestDecisionCountsIncludeIsolatedCorruptArrivals(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	opts := f.options()
	opts.WriteAudit = sink.write
	o := f.start(opts)
	bad, err := admission.CanonicalAddress("192.0.2.66", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	setOwnerHook(t, o, &drainGroupOf, func(in *admission.Ingress, l *store.AdmissionLedger, items []admission.IngressItem) (admission.DrainReport, error) {
		return in.DrainTaken(&damagedTargetLedger{Ledger: l, bad: bad}, items, arrivalRequest)
	})
	for i := range 2 {
		submitObservation(t, o, p, "192.0.2.66", fmt.Sprintf("offset=%d", i+1), f.host.now())
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
	}
	if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
		t.Fatal(err)
	}
	if got := sink.previews(); len(got) != 1 || got[0] != "2026-10-04T13:00:00Z block_ip unknown scan refused invalid 2" {
		t.Fatalf("isolated damage is missing: %q", got)
	}
}

func TestDecisionCountsAtStopWithoutAnOpenLedger(t *testing.T) {
	f := newOwnerFixture(t)
	sink := &actionSink{}
	opts := f.options()
	opts.DB, opts.WriteAudit = nil, sink.write
	comparisonClock(t, f.host.now)
	o := f.start(opts)
	o.Refuse(admission.KindBlockIP, sshFinding(f.host.now(), "offset=1", alert.High), 0, errors.New("ledger unavailable"))
	o.Stop()
	if got := sink.previews(); len(got) != 1 || got[0] != "2026-10-04T13:00:00Z block_ip unknown scan refused invalid 1" {
		t.Fatalf("startup failure lost the clean-stop hour: %q", got)
	}
}

func TestDecisionCountsIncludeLifetimeRefusals(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	opts := respondOptions(f)
	opts.WriteAudit = sink.write
	comparisonClock(t, f.host.now)
	o := f.start(opts)
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=1", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, 0, time.Hour, 2*time.Hour); err == nil {
		t.Fatal("several lifetimes accepted")
	}
	if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
		t.Fatal(err)
	}
	if got := sink.previews(); len(got) != 1 || got[0] != "2026-10-04T13:00:00Z block_ip unknown scan refused invalid 1" {
		t.Fatalf("lifetime refusal missing: %q", got)
	}
}

func TestDecisionCountsNeverRetainAPartialOldHour(t *testing.T) {
	var c comparison
	at := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	key := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionQueued}
	for i := range maxUnwrittenRows / 2 {
		key.kind = admission.KindBlockIP
		c.addAt(key, at.Add(time.Duration(i)*time.Hour))
		key.kind = admission.KindChallenge
		c.addAt(key, at.Add(time.Duration(i)*time.Hour))
	}
	c.addAt(key, at.Add(time.Duration(maxUnwrittenRows/2)*time.Hour))
	rows, _ := c.take(at.Add(time.Duration(maxUnwrittenRows/2)*time.Hour), true)
	if len(rows) != maxUnwrittenRows-1 || rows[0].Timestamp != at.Add(2*time.Hour) || rows[1].Timestamp != rows[0].Timestamp {
		t.Fatalf("a partial old hour survived: %d %+v", len(rows), rows[:min(2, len(rows))])
	}
}

func TestDecisionCountsAcknowledgeOnlyTheWrittenBatch(t *testing.T) {
	at := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	o := &Owner{now: at.Add(time.Duration(maxUnwrittenRows) * time.Hour)}
	o.opts.WriteAudit = func(rows []actionlog.Record) error {
		close(started)
		<-release
		return nil
	}
	key := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionRefused, reason: admission.ReasonAttribution}
	for i := range maxUnwrittenRows {
		o.compare.addAt(key, at.Add(time.Duration(i)*time.Hour))
	}
	go func() {
		o.writeComparison(false)
		close(done)
	}()
	<-started
	// The bounded queue retires an old row and adds a row absent from the
	// in-flight write. Its acknowledgment must keep that new row.
	o.compare.addAt(key, o.now)
	o.compare.addAt(key, o.now.Add(time.Hour))
	close(release)
	<-done
	rows, _ := o.compare.take(o.now.Add(time.Hour), false)
	if len(rows) != 1 || rows[0].Timestamp != o.now.Add(time.Hour) || rows[0].Count != 1 {
		t.Fatalf("acknowledgment lost a newer unwritten row: %+v", rows)
	}
}

func TestDecisionCountsIncludeContainmentRefusals(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	opts := respondOptions(f)
	opts.WriteAudit = sink.write
	comparisonClock(t, f.host.now)
	o := f.start(opts)
	v6 := sshFinding(f.host.now(), "offset=1", alert.High)
	v6.SourceIP = "2001:db8::10"
	root, err := mintFinding(o, v6)
	if err != nil {
		t.Fatal(err)
	}
	err = o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryChallengeTimeout)
	if reason, ok := admission.ReasonOf(err); !ok || reason != admission.ReasonUnsupportedContainment {
		t.Fatalf("missing containment refusal: %v", err)
	}
	if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
		t.Fatal(err)
	}
	if got := sink.previews(); len(got) != 1 || got[0] != "2026-10-04T13:00:00Z block_ip unknown challenge_timeout refused unsupported_containment 1" {
		t.Fatalf("containment refusal missing: %q", got)
	}
}

func TestDecisionCountsIncludeMemoryMerges(t *testing.T) {
	for _, outcome := range []string{"queued", "refused", "damaged", "during commit", "same finding during commit"} {
		t.Run(outcome, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			sink := &actionSink{}
			opts := respondOptions(f)
			opts.WriteAudit = sink.write
			o := f.start(opts)
			finding := sshFinding(f.host.now(), "offset=one-observation", alert.High)
			finding.SourceIP = "192.0.2.66"
			first, err := mintFinding(o, finding)
			if err != nil {
				t.Fatal(err)
			}
			finding.Message = "Another report of the same observation"
			second, err := mintFinding(o, finding)
			if err != nil {
				t.Fatal(err)
			}
			if first.ID() != second.ID() || first.FindingID() == second.FindingID() || !first.SameExceptFinding(second) {
				t.Fatal("fixture does not remint one observation under another finding")
			}
			if err := o.Respond(admission.KindBlockIP, targetOf(first), first, 0); err != nil {
				t.Fatal(err)
			}
			if err := o.Respond(admission.KindBlockIP, targetOf(second), second, 0); err != nil {
				t.Fatal(err)
			}
			previous := drainGroupOf
			injected := false
			setOwnerHook(t, o, &drainGroupOf, func(in *admission.Ingress, l *store.AdmissionLedger, items []admission.IngressItem) (admission.DrainReport, error) {
				if !injected && (outcome == "during commit" || outcome == "same finding during commit" || outcome == "damaged") {
					injected = true
					third := second
					if outcome != "same finding during commit" {
						finding.Message = "A later report of the same observation"
						var err error
						third, err = mintFinding(o, finding)
						if err != nil {
							return admission.DrainReport{}, err
						}
					}
					if err := o.Respond(admission.KindBlockIP, targetOf(third), third, 0); err != nil {
						return admission.DrainReport{}, err
					}
				}
				switch outcome {
				case "refused":
					return in.DrainTaken(l, items, func(s admission.Submission) (admission.CandidateRequest, error) {
						r, err := arrivalRequest(s)
						r.Target, _ = admission.CanonicalAddress("192.0.2.67", admission.Caps{IPv6: true})
						return r, err
					})
				case "damaged":
					return in.DrainTaken(&damagedTargetLedger{Ledger: l, bad: first.Target()}, items, arrivalRequest)
				default:
					return previous(in, l, items)
				}
			})
			if err := o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			if err := o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			if o.ingress.Len() != 0 {
				t.Fatalf("unacknowledged selections remain: %d", o.ingress.Len())
			}
			if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
				t.Fatal(err)
			}
			want := []string{"2026-10-04T13:00:00Z block_ip unknown scan coalesced  1", "2026-10-04T13:00:00Z block_ip unknown scan queued  1"}
			if outcome == "during commit" || outcome == "same finding during commit" {
				want[0] = "2026-10-04T13:00:00Z block_ip unknown scan coalesced  2"
			}
			if outcome == "refused" {
				// The ledger binds the moved target as the ingress does.
				want = []string{"2026-10-04T13:00:00Z block_ip unknown scan refused attribution 2"}
				sink.mu.Lock()
				for _, r := range sink.recs {
					if r.Count > 0 && r.Cause != "target_mismatch" {
						t.Errorf("refusal row cause %q, want target_mismatch", r.Cause)
					}
				}
				sink.mu.Unlock()
			}
			if outcome == "damaged" {
				want = []string{"2026-10-04T13:00:00Z block_ip unknown scan refused invalid 3"}
			}
			if got := sink.previews(); !equalStrings(got, want) {
				t.Fatalf("%s: rows = %q, want %q", outcome, got, want)
			}
		})
	}
}
func TestDecisionCountsKeepTheAdmissionHourFloor(t *testing.T) {
	var c comparison
	at := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	key := compareKey{entry: admission.EntryScan, check: "pam_bruteforce", kind: admission.KindBlockIP, decision: decisionRefused, reason: admission.ReasonAttribution}
	c.begin(at)
	c.addAt(key, at.Add(-2*time.Hour))
	rows, through := c.take(at.Add(-2*time.Hour), true)
	if len(rows) != 1 || rows[0].Timestamp != at.Add(time.Hour) || rows[0].Count != 1 {
		t.Fatalf("a backward wall step escaped the admission hour floor: %+v", rows)
	}
	c.written(through)
	c.addAt(key, at.Add(-time.Hour))
	rows, _ = c.take(at.Add(-time.Hour), true)
	if len(rows) != 1 || rows[0].Timestamp != at.Add(time.Hour) || rows[0].Count != 1 {
		t.Fatalf("a final flush rewound the summary clock: %+v", rows)
	}
}

// A dry run counts each committed forecast ending as a dry_run
// decision with its prediction, a fixed field apart from the refusal
// reason, so set_full never reads as a terminal reason. A pick waiting for
// the engine is not counted until it ends.
func TestOwnerCountsDryRunEndingsByPrediction(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	sink := &actionSink{}
	opts := executeOptions(f, blocks)
	opts.WriteAudit = sink.write
	opts.Policy = (&policyReader{p: dryPolicy(1)}).read
	o := f.start(opts)
	heldMono(t, o)
	for _, addr := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
	}
	queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13", admission.KindPromote)
	turn(t, o)
	f.host.advance(time.Hour)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	got := map[string]uint64{}
	for _, r := range sink.recs {
		if r.Result != "dry_run" {
			continue
		}
		if r.Error != "" || r.Count == 0 || r.Target != "" {
			t.Fatalf("malformed dry-run row %+v", r)
		}
		got[r.Action+" "+r.Prediction] += r.Count
	}
	want := map[string]uint64{"block_ip capacity_admit": 2, "block_ip equal_tier_wait": 1, "promote not_modelled": 1}
	if !maps.Equal(got, want) {
		t.Fatalf("dry-run rows = %v, want %v", got, want)
	}
	for _, r := range sink.recs {
		if r.Result != "dry_run" && r.Prediction != "" {
			t.Fatalf("a %s row names a prediction: %+v", r.Result, r)
		}
	}
}

// An attribution refusal's hourly row names its cause, so the comparison
// separates findings no producer stamped from kinds the check refuses. Other
// refusals name none.
func TestOwnerHourlyRefusalsNameTheAttributionCause(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	opts := respondOptions(f)
	opts.WriteAudit = sink.write
	o := f.start(opts)
	unstamped := sshFinding(f.host.now(), "offset=1", alert.High)
	unstamped.Observation = alert.Observation{}
	unvouched := sshFinding(f.host.now(), "offset=2", alert.High)
	unvouched.Attribution = admission.AttributionUnknown
	for _, bad := range []alert.Finding{unstamped, unvouched, unvouched} {
		_, err := mintFinding(o, bad)
		o.Refuse(admission.KindBlockIP, bad, 0, err)
	}
	o.Refuse(admission.KindBlockIP, sshFinding(f.host.now(), "offset=3", alert.High), 0, &admission.Error{Reason: admission.ReasonPolicy, Detail: "x"})
	f.host.advance(time.Hour)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	sink.mu.Lock()
	for _, r := range sink.recs {
		if r.Count > 0 {
			got[r.Error+"/"+r.Cause] += r.Count
		}
	}
	sink.mu.Unlock()
	want := map[string]uint64{"attribution/no_observation": 1, "attribution/kind_not_allowed": 2, "policy/": 1}
	if !maps.Equal(got, want) {
		t.Fatalf("rows by reason and cause %v, want %v", got, want)
	}
}

// A standing refusal keeps the preview stamp through mode changes and
// ledger reopens. Its summary and step must agree on what legacy applied.
func TestOwnerPreviewWithheldWritesStep(t *testing.T) {
	for _, mode := range []string{"live", "before live start", "restart without engine", "switch to dry run"} {
		t.Run(mode, func(t *testing.T) {
			p := withIntelRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			sink := &actionSink{}
			policies := &policyReader{p: validPolicy(1)}
			opts := previewOptions(f)
			if mode != "before live start" {
				opts = executeOptions(f, newFakeBlocks())
				opts.Policy = policies.read
			}
			opts.WriteAudit = sink.write
			opts.Standing = standingOf(map[string]string{"192.0.2.41": "alice"})
			opts.Withheld = func(w []Withhold) { t.Errorf("preview delivered %+v", w) }
			o := f.start(opts)
			turn(t, o)
			id := queuedIntel(t, o, p, f.host, "192.0.2.41", func(req *admission.CandidateRequest) {
				req.Entry, req.Preview, req.PreviewTTL = admission.EntryIncident, true, 7*24*time.Hour
			})
			switch mode {
			case "restart without engine":
				o.Stop()
				opts.Blocks, opts.Policy = nil, nil
				o = f.start(opts)
			case "switch to dry run":
				policies.publish(dryPolicy(2))
			}
			turn(t, o)
			ended := candidate(t, o, id)
			if ended.State != admission.StateWithheld || ended.Reason != admission.ReasonCustomerStanding || ended.Attempts != 0 {
				t.Fatalf("candidate = %+v, want withheld for standing without an attempt", ended)
			}
			turn(t, o)
			o.Stop()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			var steps, counted uint64
			for _, row := range sink.recs {
				if row.Result != decisionRefused || row.Error != "customer_standing" {
					t.Fatalf("unexpected action row %+v", row)
				}
				if row.Count != 0 {
					if row.Preview != admission.FlipIncident7d || row.ActorDetail != admission.EntryIncident.String() ||
						row.Action != admission.KindBlockIP.String() || row.Reason != registeredCheck("reputation") {
						t.Errorf("refusal counted under the wrong summary: %+v", row)
					}
					counted += row.Count
					continue
				}
				steps++
				row.Result, row.Error = decisionObserve, ""
				checkStep(t, row, endedPreview{id: id, c: ended, at: f.host.now()}, "0123456789abcdef", 7*24*time.Hour, admission.FlipIncident7d)
			}
			if steps != 1 || counted != 1 {
				t.Fatalf("got %d refusal steps and %d refusals counted, want one each", steps, counted)
			}
		})
	}
}

// A stamped preview no flip names has no flip for a refused step to carry,
// and the comparison refuses a refused step without one. Withheld for
// standing, it writes no step; its unlabeled refusal count explains the
// legacy block with its entry.
func TestOwnerFlipLessWithheldWritesNoStep(t *testing.T) {
	for _, mode := range []string{"live", "before live start", "switch to dry run"} {
		t.Run(mode, func(t *testing.T) {
			p := withIntelRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			sink := &actionSink{}
			policies := &policyReader{p: validPolicy(1)}
			opts := previewOptions(f)
			if mode != "before live start" {
				opts = executeOptions(f, newFakeBlocks())
				opts.Policy = policies.read
			}
			opts.WriteAudit = sink.write
			opts.Standing = standingOf(map[string]string{"192.0.2.41": "alice"})
			o := f.start(opts)
			turn(t, o)
			// Longer than the lease, but no flip names three days.
			id := queuedIntel(t, o, p, f.host, "192.0.2.41", func(req *admission.CandidateRequest) {
				req.Entry, req.Preview, req.PreviewTTL = admission.EntryIncident, true, 3*24*time.Hour
			})
			if mode == "switch to dry run" {
				policies.publish(dryPolicy(2))
			}
			turn(t, o)
			if ended := candidate(t, o, id); ended.State != admission.StateWithheld || ended.Reason != admission.ReasonCustomerStanding {
				t.Fatalf("candidate = %+v, want withheld for standing", ended)
			}
			turn(t, o)
			o.Stop()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			var counted uint64
			for _, row := range sink.recs {
				if row.Count == 0 || row.Result != decisionRefused || row.Error != "customer_standing" || row.Preview != "" ||
					row.ActorDetail != admission.EntryIncident.String() || row.Action != admission.KindBlockIP.String() {
					t.Fatalf("unexpected action row %+v", row)
				}
				counted += row.Count
			}
			if counted != 1 {
				t.Fatalf("counted %d unlabeled refusals, want one", counted)
			}
		})
	}
}

// A stamped preview the schedule withholds for standing while recovery
// holds its address writes the refused step and labelled count a withheld
// reservation writes, once, from the ledger's ending.
func TestOwnerScheduleWithheldPreviewWritesStep(t *testing.T) {
	for _, mode := range []string{"live", "switch to dry run"} {
		t.Run(mode, func(t *testing.T) {
			p := withIntelRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			sink := &actionSink{}
			policies := &policyReader{p: validPolicy(1)}
			opts := executeOptions(f, newFakeBlocks())
			opts.Policy = policies.read
			opts.WriteAudit = sink.write
			opts.Standing = standingOf(map[string]string{"192.0.2.41": "alice"})
			opts.Withheld = func(w []Withhold) { t.Errorf("preview delivered %+v", w) }
			o := f.start(opts)
			turn(t, o)
			// A running promotion of the address holds it for recovery.
			holder := queuedIntel(t, o, p, f.host, "192.0.2.41", func(req *admission.CandidateRequest) { req.Kind = admission.KindPromote })
			if err := o.do(func() error {
				_, a, _, err := o.ledger.Reserve(holder, admission.LaneGeneral, o.now.Add(time.Hour))
				if err != nil {
					return err
				}
				_, _, _, err = o.ledger.Execute(a.Attempt.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			id := queuedIntel(t, o, p, f.host, "192.0.2.41", func(req *admission.CandidateRequest) {
				req.Entry, req.Preview, req.PreviewTTL = admission.EntryIncident, true, 7*24*time.Hour
			})
			if mode == "switch to dry run" {
				policies.publish(dryPolicy(2))
			}
			turn(t, o)
			ended := candidate(t, o, id)
			if ended.State != admission.StateWithheld || ended.Reason != admission.ReasonCustomerStanding || ended.Attempts != 0 {
				t.Fatalf("candidate = %+v, want withheld for standing without an attempt", ended)
			}
			turn(t, o)
			o.Stop()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			var steps, counted uint64
			for _, row := range sink.recs {
				if row.Result != decisionRefused || row.Error != "customer_standing" {
					continue
				}
				if row.Count != 0 {
					if row.Preview != admission.FlipIncident7d || row.ActorDetail != admission.EntryIncident.String() ||
						row.Action != admission.KindBlockIP.String() || row.Reason != registeredCheck("reputation") {
						t.Errorf("refusal counted under the wrong summary: %+v", row)
					}
					counted += row.Count
					continue
				}
				steps++
				row.Result, row.Error = decisionObserve, ""
				checkStep(t, row, endedPreview{id: id, c: ended, at: f.host.now()}, "0123456789abcdef", 7*24*time.Hour, admission.FlipIncident7d)
			}
			if steps != 1 || counted != 1 {
				t.Fatalf("got %d refusal steps and %d refusals counted, want one each", steps, counted)
			}
		})
	}
}

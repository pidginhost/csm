package admissionowner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

// Listed executable, an ASN crawl range is forecast like any range.
func TestForecastModelsExecutableASNCrawlRange(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := dryPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	o, _, _ := policyOwner(t, f, blocks, policy)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	turn(t, o)
	fc := forecastOf(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 || fc.picks[admission.PredictNotModelled] != 0 || len(blocks.snapshots) != 1 || len(fc.entries) != 1 {
		t.Fatalf("crawl state %s, attempts %d, predictions %v, snapshots %d, entries %d", c.State, c.Attempts, fc.picks, len(blocks.snapshots), len(fc.entries))
	}
}

// A queued crawl retry through an executable entry keeps its earlier
// attempt and charge on restart and stays admission's work: with the set
// full it waits for room instead of turning into a preview.
func TestOwnerKeepsExecutableASNCrawlRetry(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	opts := executeOptions(f, blocks)
	opts.Policy = func() ExecutionPolicy { return policy }
	o := f.start(opts)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	if err := o.do(func() error {
		_, a, _, err := o.ledger.Reserve(id, admission.LaneGeneral, o.now.Add(time.Hour))
		if err != nil {
			return err
		}
		_, _, err = o.ledger.Finish(a.Attempt.ID, admission.DispositionFailed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	due := candidate(t, o, id).NotBefore
	o.Stop()
	f.host.advance(due.Sub(f.host.now()))
	blocks.temp, blocks.limit = 4, 4
	o = f.start(opts)
	turn(t, o)
	c := candidate(t, o, id)
	if _, applies := blocks.calls(); c.State != admission.StateQueued || c.Attempts != 1 || liveUsed(t, o) != 1 || len(applies) != 0 {
		t.Fatalf("restored crawl state %s, attempts %d, applies %d", c.State, c.Attempts, len(applies))
	}
}

// Through an executable crawl entry a crawl range is queued unstamped,
// for admission to apply.
func TestOwnerQueuesExecutableASNCrawlRange(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	o, _, _ := policyOwner(t, f, blocks, policy)
	finding := sshFinding(f.host.now(), "offset=1", alert.High)
	finding.SourceIP = "198.51.100.7"
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Respond(admission.KindBlockSubnet, testRange, root, admission.EntryASNCrawl); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	q := queuedCandidates(t, o)
	if len(q) != 1 || q[0].Preview || q[0].Entry != admission.EntryASNCrawl {
		t.Fatalf("queued crawl = %+v, want one for admission to apply", q)
	}
}

// An unstamped crawl range queued through an executable entry stays
// admission's to apply after a restart.
func TestOwnerRestoresExecutableASNCrawlRange(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	opts := executeOptions(f, blocks)
	opts.Policy = func() ExecutionPolicy { return policy }
	o := f.start(opts)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	o.Stop()
	o = f.start(opts)
	turn(t, o)
	c := candidate(t, o, id)
	if _, applies := blocks.calls(); c.Preview || c.Attempts != 1 || len(applies) != 1 {
		t.Fatalf("restored crawl preview %v, attempts %d, applies %d", c.Preview, c.Attempts, len(applies))
	}
}

func TestForecastRangeCoverage(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	for _, tc := range []struct {
		key      string
		lifetime time.Duration
	}{
		{"192.0.2.0/25", time.Hour},
		{"192.0.2.0/26", time.Minute},
		{"2001:db8::/64", time.Hour},
	} {
		s.entries[tc.key] = shadowEntry{kind: admission.KindBlockSubnet, expires: shadowT0.Add(tc.lifetime)}
	}
	for _, tc := range []struct {
		key      string
		lifetime time.Duration
		want     admission.Prediction
	}{
		{"192.0.2.0/26", time.Hour, admission.PredictExistingShadow},
		{"2001:db8::/96", time.Hour + time.Second, admission.PredictExistingShadow},
		{"192.0.2.0/25", 2 * time.Hour, admission.PredictPendingRecovery},
		{"192.0.2.0/27", 2 * time.Hour, 0},
		{"192.0.2.0/24", time.Minute, 0},
		{"192.0.2.128/25", time.Minute, 0},
		// An address inside a range that lasts as long needs no element.
		{"192.0.2.1", time.Minute, admission.PredictExistingShadow},
		{"192.0.2.2", time.Hour, admission.PredictExistingShadow},
		{"2001:db8::1", time.Hour, admission.PredictExistingShadow},
		// An address takes no readback slack, as in the firewall's check.
		{"192.0.2.3", time.Hour + time.Second, 0},
		{"192.0.2.129", 2 * time.Hour, 0},
		{"192.0.2.129", time.Minute, 0},
		{"198.51.100.1", time.Minute, 0},
	} {
		m := firewall.BlockMember{ExpiresAt: shadowT0.Add(tc.lifetime)}
		if prefix, err := netip.ParsePrefix(tc.key); err == nil {
			m.Net = prefix
		} else {
			m.IP = netip.MustParseAddr(tc.key).String()
		}
		if got := s.covering(m); got != tc.want {
			t.Errorf("%s for %s: got %s, want %s", tc.key, tc.lifetime, got, tc.want)
		}
	}
}

func TestForecastCountsRangeGuardWithholds(t *testing.T) {
	for _, reason := range []admission.Reason{admission.ReasonCollateral, admission.ReasonCustomerStanding} {
		t.Run(reason.String(), func(t *testing.T) {
			producer := withTestRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			blocks := newFakeBlocks()
			blocks.refuse[testRange] = firewall.BlockRefusedAllowed
			opts := executeOptions(f, blocks)
			opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
			opts.Standing = func(admission.Target) (string, bool) {
				// Standing arrives during the firewall check, after selection.
				blocks.mu.Lock()
				defer blocks.mu.Unlock()
				return "alice", reason == admission.ReasonCustomerStanding && len(blocks.snapshots) > 0
			}
			o := f.start(opts)
			id, _ := queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			turn(t, o)
			c := candidate(t, o, id)
			key := compareKey{entry: c.Entry, check: registeredCheck(c.Check), kind: c.Key.Kind, decision: decisionRefused, reason: reason}
			o.compare.mu.Lock()
			count := o.compare.counts[key]
			o.compare.mu.Unlock()
			if c.State != admission.StateWithheld || c.Reason != reason || c.Attempts != 0 || count != 1 {
				t.Fatalf("state %s, reason %s, attempts %d, comparison count %d", c.State, c.Reason, c.Attempts, count)
			}
		})
	}
}

// A shorter real row at the exact prefix leaves its member pending in
// isolation. A separate enclosing forecast block can already cover it.
func TestForecastEnclosingRangeBesidePendingRow(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	const child = "198.51.100.0/25"
	childTarget, err := admission.CanonicalPrefix(child, admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	blocks.set(func(b *fakeBlocks) { b.refuse[child] = firewall.BlockRefusedPending })
	id, _ := queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.9", admission.KindBlockSubnet, childTarget)
	turn(t, o)
	fc := forecastOf(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || fc.picks[admission.PredictExistingShadow] != 1 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 {
		t.Fatalf("child state %s, predictions %v, ceiling %+v", c.State, fc.picks, fc.ceiling)
	}
}

// The snapshot sees the longer request. By the time the owner judges the
// pending row, the preceding range has released the address and the
// original episode boundary applies to the return.
func TestForecastRangeReleasesPendingReturnInSameTurn(t *testing.T) {
	const ip = "198.51.100.1"
	for _, tc := range []struct {
		name string
		left time.Duration
	}{
		{"covered", time.Minute},
		{"stale", time.Millisecond / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			policy := dryPolicy(1)
			policy.Expiry = func(c admission.Candidate) time.Duration {
				if c.Key.Kind == admission.KindBlockSubnet {
					return time.Hour
				}
				if c.Key.Generation == 1 {
					return 2 * time.Minute
				}
				return 2 * time.Hour
			}
			o, _, _ := policyOwner(t, f, blocks, policy)
			observe(t, o, p, f, ip, "first")
			turn(t, o)
			end := forecastOf(t, o).entries[ip].expires
			f.host.advance(2*time.Minute - tc.left)
			turn(t, o)
			again := observe(t, o, p, f, ip, "return")
			rid, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			blocks.set(func(b *fakeBlocks) { b.refuse[ip] = firewall.BlockRefusedPending })
			var picks []execPick
			for _, id := range []admission.CandidateID{rid, again} {
				picks = append(picks, execPick{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral, Tier: highTier}, c: candidate(t, o, id)})
			}
			if err := o.do(func() error { return o.forecastBlocks(picks) }); err != nil {
				t.Fatal(err)
			}
			blocks.mu.Lock()
			batch := blocks.snapshots[len(blocks.snapshots)-1]
			blocks.mu.Unlock()
			if len(batch) != 2 || batch[1].IP != ip || !batch[1].ExpiresAt.After(batch[0].ExpiresAt) {
				t.Fatalf("snapshot did not check a longer address block: %+v", batch)
			}
			fc := forecastOf(t, o)
			if !fc.answered[ip].Equal(end) || len(fc.entries) != 1 || fc.entries[testRange].kind != admission.KindBlockSubnet ||
				fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 2 {
				t.Fatalf("range did not take over the address: %+v", fc)
			}
			c := candidate(t, o, again)
			if tc.left < time.Millisecond {
				if !c.State.Terminal() || c.Reason != admission.ReasonStale || fc.picks[admission.PredictExistingShadow] != 0 {
					t.Fatalf("unencodable return = %s, %s, predictions %v", c.State, c.Reason, fc.picks)
				}
			} else if c.State != admission.StateDryRun || fc.picks[admission.PredictExistingShadow] != 1 {
				t.Fatalf("covered return = %s, %s, predictions %v", c.State, c.Reason, fc.picks)
			}
		})
	}
}

// A shorter forecast re-admission cannot change an episode's original
// verified end. After a range releases it, a later generation can still
// outlast the range.
func TestForecastRangeReleaseKeepsVerifiedEpisodeEnd(t *testing.T) {
	const ip = "198.51.100.1"
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, policies, mono := policyOwner(t, f, blocks, validPolicy(1))
	first := observe(t, o, p, f, ip, "first")
	turn(t, o)
	original := candidate(t, o, first)
	if original.State != admission.StateVerified {
		t.Fatalf("first block = %s, want verified", original.State)
	}
	blocks.set(func(b *fakeBlocks) { b.removed[ip] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	later(t, o, f, mono)
	blocks.set(func(b *fakeBlocks) { delete(b.removed, ip) })
	short := dryPolicy(2)
	short.Expiry = func(admission.Candidate) time.Duration { return time.Hour }
	policies.publish(short)
	turn(t, o)
	observe(t, o, p, f, ip, "short")
	turn(t, o)
	queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	if fc := forecastOf(t, o); !fc.answered[ip].Equal(f.host.now().Add(time.Hour)) || len(fc.entries) != 1 || fc.entries[testRange].kind != admission.KindBlockSubnet {
		t.Fatalf("range did not release the shorter return: %+v", fc)
	}
	policies.publish(dryPolicy(3))
	f.host.advance(time.Second)
	again := observe(t, o, p, f, ip, "long")
	turn(t, o)
	if c := candidate(t, o, again); c.Key.Episode != original.Key.Episode || c.Key.Generation != 3 || c.State != admission.StateDryRun {
		t.Fatalf("return = %+v", c)
	}
	fc := forecastOf(t, o)
	blocks.mu.Lock()
	batch := blocks.snapshots[len(blocks.snapshots)-1]
	blocks.mu.Unlock()
	if len(batch) != 1 || batch[0].IP != ip || !batch[0].ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatalf("snapshot checked %+v, want the verified end %v", batch, original.ExpiresAt)
	}
	if !fc.entries[ip].expires.Equal(original.ExpiresAt) || fc.picks[admission.PredictCapacityAdmit] != 3 || fc.picks[admission.PredictExistingShadow] != 0 {
		t.Fatalf("return ends at %v, want %v, predictions %v", fc.entries[ip].expires, original.ExpiresAt, fc.picks)
	}
}

// A forecast range releases the address blocks inside it that end no
// later, as a verified range releases ledger members, and their addresses
// stay answered until those blocks' expiry. A member that outlives the
// range, an address outside it and a narrower range keep their slots.
func TestForecastRangeReleasesShorterMembers(t *testing.T) {
	for _, tc := range []struct{ prefix, narrower, short, long, outside, next, last string }{
		{"192.0.2.0/24", "192.0.2.128/25", "192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2", "198.51.100.3"},
		{"2001:db8::/64", "2001:db8::8000:0:0:0/65", "2001:db8::1", "2001:db8::2", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			s := testShadow(t, freshCeiling(t, 2000), nil)
			// Nine automatic slots: seven general, two reserved.
			adm := firewall.BlockAdmission{Temporary: 8, Unclaimed: 8, Limit: 17}
			ends := shadowT0.Add(time.Hour)
			admit := func(key string, kind admission.Kind, expires time.Time) admission.Prediction {
				t.Helper()
				parse := admission.CanonicalAddress
				if kind == admission.KindBlockSubnet {
					parse = admission.CanonicalPrefix
				}
				target, err := parse(key, admission.Caps{IPv6: true})
				if err != nil {
					t.Fatal(err)
				}
				p, change, err := s.admit(key, kind, expires, generalOnly, shadowT0, adm, shadowRank{target: target})
				if err != nil {
					t.Fatal(err)
				}
				s.commit(p, change, shadowT0)
				return p
			}
			for _, m := range []struct {
				key     string
				kind    admission.Kind
				expires time.Time
			}{
				{tc.narrower, admission.KindBlockSubnet, ends.Add(-time.Minute)},
				{tc.short, admission.KindBlockIP, ends},
				{tc.long, admission.KindBlockIP, ends.Add(time.Second)},
				{tc.outside, admission.KindBlockIP, ends},
				{tc.prefix, admission.KindBlockSubnet, ends},
			} {
				if p := admit(m.key, m.kind, m.expires); p != admission.PredictCapacityAdmit {
					t.Fatalf("%s = %s", m.key, p)
				}
			}
			if _, held := s.entries[tc.short]; held || !s.answered[tc.short].Equal(ends) {
				t.Errorf("short member held %v, answered until %v", held, s.answered[tc.short])
			}
			for _, key := range []string{tc.narrower, tc.long, tc.outside} {
				if _, held := s.entries[key]; !held {
					t.Errorf("%s left the model", key)
				}
			}
			if p := admit(tc.next, admission.KindBlockIP, ends); p != admission.PredictCapacityAdmit {
				t.Fatalf("pick after the range = %s, want capacity_admit", p)
			}
			if p := admit(tc.last, admission.KindBlockIP, ends); p != admission.PredictSetFull {
				t.Fatalf("last pick = %s, want set_full: only the short member left", p)
			}
		})
	}
}

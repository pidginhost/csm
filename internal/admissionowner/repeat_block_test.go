package admissionowner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// An enclosing forecast range follows the same rules as a saved range.
// Only another prefix can use the earlier requested end.
func TestRepeatRangeCoverageInForecast(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	s.entries[testRange] = shadowEntry{kind: admission.KindBlockSubnet, expires: shadowExpiry}
	m := firewall.BlockMember{IP: "198.51.100.20", Needed: shadowExpiry.Add(-time.Minute), ExpiresAt: shadowExpiry.Add(time.Nanosecond)}
	if got := s.covering(m); got != 0 {
		t.Errorf("shorter enclosing range answered an address: %s", got)
	}
	m.ExpiresAt = shadowExpiry
	if got := s.covering(m); got != admission.PredictExistingShadow {
		t.Errorf("range ending with the address: %s", got)
	}
	m = firewall.BlockMember{Net: netip.MustParsePrefix("198.51.100.0/25"), Needed: shadowExpiry.Add(30 * time.Second), ExpiresAt: shadowExpiry.Add(time.Hour)}
	if got := s.covering(m); got != admission.PredictExistingShadow {
		t.Errorf("enclosing range at the repeat boundary: %s", got)
	}
	m.Needed = m.Needed.Add(time.Nanosecond)
	if got := s.covering(m); got != 0 {
		t.Errorf("shorter enclosing range answered a longer request: %s", got)
	}
}

// A second path can block an address just before this request for the same
// block is queued. The request needs the lifetime counted from when it was
// queued, however long it then waits; a block that is really shorter still
// holds the address.
func TestOwnerJudgesAnExistingBlockFromWhenTheRequestWasQueued(t *testing.T) {
	for _, tc := range []struct {
		name  string
		short time.Duration // how much earlier the block ends than the request needs
		wait  time.Duration // how long the request waited before this turn
		state admission.State
		want  admission.Reason
	}{
		{"just before", 1030 * time.Millisecond, 0, admission.StateRefused, admission.ReasonExistingEffect},
		{"already waited", 1030 * time.Millisecond, 40 * time.Minute, admission.StateRefused, admission.ReasonExistingEffect},
		{"same end, already waited", 0, 40 * time.Minute, admission.StateRefused, admission.ReasonExistingEffect},
		{"really shorter", 10 * time.Minute, 0, admission.StateQueued, admission.ReasonPendingRecovery},
		{"really shorter, already waited", 10 * time.Minute, 40 * time.Minute, admission.StateQueued, admission.ReasonPendingRecovery},
	} {
		for _, kind := range []string{"live", "forecast"} {
			t.Run(tc.name+" "+kind, func(t *testing.T) {
				p := withTestRegistry(t)
				f := newOwnerFixture(t)
				blocks := newFakeBlocks()
				blocks.limit = 4
				var o *Owner
				var mono *fakeMono
				if kind == "live" {
					o = f.start(executeOptions(f, blocks))
					mono = heldMono(t, o)
				} else {
					o, _, mono = policyOwner(t, f, blocks, dryPolicy(1))
				}
				id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
				c := candidate(t, o, id)
				var lifetime time.Duration
				if err := o.do(func() error { lifetime = o.expiryOf(c, c.FirstQueued).Sub(c.FirstQueued); return nil }); err != nil {
					t.Fatal(err)
				}
				blocks.set(func(b *fakeBlocks) {
					b.held = map[string]time.Time{"192.0.2.10": c.FirstQueued.Add(lifetime - tc.short)}
				})
				mono.advance(tc.wait)
				f.host.advance(tc.wait)
				turn(t, o)
				c = candidate(t, o, id)
				if kind == "forecast" && tc.want == admission.ReasonExistingEffect {
					if fc := forecastOf(t, o); c.State != admission.StateDryRun || fc.picks[admission.PredictExistingActual] != 1 {
						t.Fatalf("request = state %s reason %s, forecast %v, want it answered by the existing block", c.State, c.Reason, fc.picks)
					}
					return
				}
				if c.State != tc.state || c.Reason != tc.want || c.Attempts != 0 {
					t.Fatalf("request = state %s reason %s attempts %d, want %s %s 0", c.State, c.Reason, c.Attempts, tc.state, tc.want)
				}
			})
		}
	}
}

// A granted long block outlasts an ordinary one, so it waits for that block
// to end. A long block made just before answers it, also after a wait.
func TestOwnerJudgesALongGrantByItsOwnLifetime(t *testing.T) {
	for _, tc := range []struct {
		name string
		held time.Duration
		wait time.Duration
		want admission.Reason
	}{
		{"ordinary block", 24 * time.Hour, 0, admission.ReasonPendingRecovery},
		{"long block", admission.LongLifetime - 2*time.Second, 0, admission.ReasonExistingEffect},
		{"long block after a wait", admission.LongLifetime - 2*time.Second, 40 * time.Minute, admission.ReasonExistingEffect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := validPolicy(1)
			policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
			blocks := newFakeBlocks()
			blocks.limit = 4
			o, f, picks := queueRepeatBlocks(t, policy, blocks)
			queued := picks[0].c.FirstQueued
			blocks.set(func(b *fakeBlocks) {
				b.held = map[string]time.Time{"192.0.2.70": queued.Add(tc.held)}
			})
			f.host.advance(tc.wait)
			if err := o.do(func() error { o.now = o.now.Add(tc.wait); return o.execute(picks[:1]) }); err != nil {
				t.Fatal(err)
			}
			if c := candidate(t, o, picks[0].pick.ID); c.Reason != tc.want || c.Attempts != 0 {
				t.Fatalf("request = state %s reason %s attempts %d, want %s", c.State, c.Reason, c.Attempts, tc.want)
			}
		})
	}
}

// Work behind a shorter block waits once. Every later turn finds the same
// wait, so it is neither counted nor reported as another missed response.
func TestOwnerReportsOneWaitBehindAShorterBlock(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityCritical, "192.0.2.10")
	blocks.set(func(b *fakeBlocks) {
		b.held = map[string]time.Time{"192.0.2.10": f.host.now().Add(time.Hour)}
	})
	turn(t, o)
	first, gap := candidate(t, o, id), ledgerStatus(t, o).Notices.LastCriticalGap
	if first.Reason != admission.ReasonPendingRecovery || gap.IsZero() {
		t.Fatalf("first wait = %+v, gap %v", first, gap)
	}
	for range 3 {
		mono.advance(2 * time.Second)
		f.host.advance(2 * time.Second)
		turn(t, o)
	}
	if checks, _ := blocks.calls(); len(checks) != 4 {
		t.Fatalf("the waiting request was checked %d times, want every turn", len(checks))
	}
	if c := candidate(t, o, id); c.Transitions != first.Transitions || c.Reason != first.Reason {
		t.Fatalf("the same wait was recorded again: %d transitions, want %d", c.Transitions, first.Transitions)
	}
	if again := ledgerStatus(t, o).Notices.LastCriticalGap; !again.Equal(gap) {
		t.Fatalf("the same wait was reported again at %v, first at %v", again, gap)
	}
	// The wait ends with the block.
	blocks.set(func(b *fakeBlocks) { b.held = map[string]time.Time{} })
	mono.advance(2 * time.Second)
	f.host.advance(2 * time.Second)
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateVerified || c.Reason != 0 {
		t.Fatalf("after the block ended = %+v, want it applied", c)
	}
	checkBlockWaits(t, o, 0, 0)
}

// A long grant that falls back to the ordinary lifetime is judged by that
// lifetime, counted from when the request was queued.
func TestOwnerJudgesALongFallbackFromWhenTheRequestWasQueued(t *testing.T) {
	policy := validPolicy(1)
	policy.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
	blocks := newFakeBlocks()
	blocks.limit = 4
	o, f, picks := queueRepeatBlocks(t, policy, blocks)
	queued := picks[0].c.FirstQueued
	setOwnerHook(t, o, &reserveLongLedger, func(*store.AdmissionLedger, admission.CandidateID, admission.Lane, time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
		blocks.set(func(b *fakeBlocks) { b.held = map[string]time.Time{"192.0.2.70": queued.Add(24 * time.Hour)} })
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	})
	const wait = 40 * time.Minute
	f.host.advance(wait)
	if err := o.do(func() error { o.now = o.now.Add(wait); return o.execute(picks[:1]) }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, picks[0].pick.ID); c.Reason != admission.ReasonExistingEffect || c.Attempts != 0 {
		t.Fatalf("request = state %s reason %s attempts %d, want it answered by the existing block", c.State, c.Reason, c.Attempts)
	}
}

func checkBlockWaits(t *testing.T, o *Owner, held, queued int) {
	t.Helper()
	if err := o.do(func() error {
		if len(o.engineHeld) != held || len(o.queuedLease) != queued {
			t.Errorf("tracked %d engine waits and %d queue times, want %d and %d", len(o.engineHeld), len(o.queuedLease), held, queued)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Once the engine releases the address the only wait is for the panel.
// Pending verdicts are passed over by the scheduler, so the turn which
// asks the panel has to clear the old reason.
func TestOwnerReleasesEngineWaitBeforeVerdict(t *testing.T) {
	for _, mode := range []string{"live", "forecast"} {
		t.Run(mode, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			panel := newFakePanel("default")
			panel.hold = make(chan struct{})
			defer close(panel.hold)
			policy := verdictPolicy(1, panel)
			policy.DryRun = mode == "forecast"
			o, _, _ := policyOwner(t, f, blocks, policy)
			const ip = "192.0.2.10"
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityCritical, ip)
			blocks.set(func(b *fakeBlocks) { b.refuse[ip] = firewall.BlockRefusedPending })
			turn(t, o)
			first := candidate(t, o, id)
			if first.Reason != admission.ReasonPendingRecovery || verdictState(t, o).Pending != 0 {
				t.Fatalf("first check = %+v, want only a recovery wait", first)
			}
			checkBlockWaits(t, o, 1, 1)
			blocks.set(func(b *fakeBlocks) { delete(b.refuse, ip) })
			for range 2 {
				turn(t, o)
				if verdictState(t, o).Pending != 1 {
					t.Fatal("released address did not reach the panel")
				}
				c := candidate(t, o, id)
				if c.State != admission.StateQueued || c.Reason != 0 || c.Transitions != first.Transitions+1 || c.Attempts != 0 {
					t.Fatalf("waiting for verdict = %+v, want the recovery wait cleared once", c)
				}
				checkBlockWaits(t, o, 0, 1)
			}
		})
	}
}

// A rejected retry runs alone, but the verdict stage has already
// checked the other picks and seen their old holds end.
func TestOwnerReleasesEngineWaitBehindIsolatedRetry(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.reject = 1
	o, _, mono := verdictOwner(t, f, blocks, newFakePanel("default"))
	const retry, other = "192.0.2.10", "192.0.2.11"
	r, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, retry)
	turn(t, o)
	readyAnswers(t, o, 1)
	turn(t, o)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, other)
	f.host.advance(2 * time.Second)
	mono.advance(2 * time.Second)
	turn(t, o)
	readyAnswers(t, o, 2)
	blocks.set(func(b *fakeBlocks) {
		b.refuse[retry], b.refuse[other] = firewall.BlockRefusedPending, firewall.BlockRefusedPending
	})
	turn(t, o)
	if c := candidate(t, o, id); c.Reason != admission.ReasonPendingRecovery {
		t.Fatalf("other pick did not wait: %+v", c)
	}
	blocks.set(func(b *fakeBlocks) { clear(b.refuse) })
	turn(t, o)
	if c := candidate(t, o, r); c.State != admission.StateVerified || c.Attempts != 2 {
		t.Fatalf("isolated retry = %+v", c)
	}
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Attempts != 0 || c.Reason != 0 {
		t.Fatalf("released pick behind isolated retry = %+v", c)
	}
}

func TestOwnerDropsSupersededEngineWaits(t *testing.T) {
	for _, why := range []string{"full", "unavailable", "duplicate", "aged out"} {
		t.Run(why, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			o := f.start(executeOptions(f, blocks))
			mono := heldMono(t, o)
			const ip = "192.0.2.10"
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityCritical, ip)
			blocks.set(func(b *fakeBlocks) { b.refuse[ip] = firewall.BlockRefusedPending })
			turn(t, o)
			if c := candidate(t, o, id); c.Reason != admission.ReasonPendingRecovery {
				t.Fatalf("first wait = %s", c.Reason)
			}
			checkBlockWaits(t, o, 1, 1)
			var want admission.Reason
			queued := 1
			blocks.set(func(b *fakeBlocks) {
				switch why {
				case "full":
					b.limit, b.temp = 4, 4
					want = admission.ReasonSetFull
				case "unavailable":
					b.checkErr = firewall.ErrConfirmPending
					want = admission.ReasonEngineUnavailable
				case "duplicate":
					b.refuse[ip] = firewall.BlockRefusedDuplicate
				case "aged out":
					f.host.advance(admission.QueueAgeLimit)
					mono.advance(admission.QueueAgeLimit)
					want = admission.ReasonStale
					queued = 0
				}
			})
			turn(t, o)
			if c := candidate(t, o, id); c.Reason != want || c.Attempts != 0 {
				t.Errorf("candidate = %s/%s attempts %d, want reason %s and no attempt", c.State, c.Reason, c.Attempts, want)
			}
			checkBlockWaits(t, o, 0, queued)
		})
	}
}

func TestOwnerCapsNeededAtTheEpisodeEnd(t *testing.T) {
	o, blocks, f, mono, pick, until, _ := readmissionPick(t)
	f.host.advance(time.Minute)
	mono.advance(time.Minute)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	if err := o.do(func() error {
		m, verified, err := o.memberOf(pick, blocks.LeaseNow())
		if err != nil {
			return err
		}
		if !verified || !m.ExpiresAt.Equal(until) || !m.Needed.Equal(until) {
			t.Errorf("verified return = %+v, want both deadlines at %v", m, until)
		}
		if err := o.beginForecast(); err != nil {
			return err
		}
		capAt := until.Add(-time.Minute)
		o.shadow.answered[m.IP] = capAt
		if got := o.forecastMember(m, !verified); got != m {
			t.Errorf("forecast moved a verified deadline: %+v", got)
		}
		if got := o.forecastMember(m, true); !got.ExpiresAt.Equal(capAt) || !got.Needed.Equal(capAt) {
			t.Errorf("forecast return = %+v, want both deadlines at %v", got, capAt)
		}
		m.Needed = capAt.Add(-time.Minute)
		if got := o.forecastMember(m, true); !got.ExpiresAt.Equal(capAt) || !got.Needed.Equal(m.Needed) {
			t.Errorf("forecast moved an earlier request: %+v", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A retry has already fixed its deadline. Shortening it for customer
// standing cannot subtract the original queue wait a second time.
func TestOwnerRetryNeedsTheShortenedDeadline(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	const ip = "192.0.2.10"
	const lead = 3 * time.Hour
	blocks.lease = func() time.Time { return f.host.now().Add(lead) }
	blocks.results[ip] = firewall.BlockResult{Effect: firewall.BlockFailed}
	policy := validPolicy(1)
	o, _, mono := policyOwner(t, f, blocks, policy)
	id := queuedRequest(t, o, p, f.host, ip, "incident", func(req *admission.CandidateRequest) {
		req.PreviewTTL = admission.IncidentSecondLifetime
	})
	turn(t, o)
	first := candidate(t, o, id)
	if first.Attempts != 1 || first.State != admission.StateQueued {
		t.Fatalf("first attempt = %+v", first)
	}
	const wait = 20 * time.Minute
	f.host.advance(wait)
	mono.advance(wait)
	o.ledger.SetStanding(standingOf(map[string]string{ip: "alice"}))
	blocks.set(func(b *fakeBlocks) { delete(b.results, ip) })
	turn(t, o)
	checks, applies := blocks.calls()
	end := f.host.now().Add(lead + policy.BlockExpiry)
	if len(checks) != 3 || len(applies) != 2 || len(applies[1]) != 1 || len(checks[1]) != 1 || len(checks[2]) != 1 {
		t.Fatalf("checks %+v, applies %+v, want a retry checked again after shortening", checks, applies)
	}
	m := applies[1][0]
	if !checks[1][0].Needed.Equal(first.ExpiresAt) || checks[2][0] != m || !m.ExpiresAt.Equal(end) || !m.Needed.Equal(end) || m.CoveredBy(end.Add(-time.Minute)) {
		t.Fatalf("retry checks %+v, applied %+v, want the shortened end %v", checks[1:], m, end)
	}
}

// A backward step leaves the lease ahead of admission. A later forward
// correction can close the gap. Neither changes the deadline a saved
// block had to meet when the request was first checked.
func TestOwnerJudgesRepeatsAcrossClockSteps(t *testing.T) {
	const ip = "192.0.2.10"
	const step = 10 * time.Minute
	for _, tc := range []struct {
		name          string
		before, after time.Duration
		want          admission.Reason
	}{
		{"backward", 0, step, admission.ReasonExistingEffect},
		{"forward correction", step, 0, admission.ReasonPendingRecovery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.lease = func() time.Time { return f.host.now().Add(tc.before) }
			o, _, mono := policyOwner(t, f, blocks, validPolicy(1))
			start := f.host.now()
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, ip)
			blocks.set(func(b *fakeBlocks) { b.refuse[ip] = firewall.BlockRefusedPending })
			turn(t, o)
			if c := candidate(t, o, id); c.Reason != admission.ReasonPendingRecovery {
				t.Fatalf("first check = %+v, want a wait", c)
			}
			const wantChecks = 2
			blocks.set(func(b *fakeBlocks) {
				b.held = map[string]time.Time{ip: start.Add(24 * time.Hour)}
				b.lease = func() time.Time { return f.host.now().Add(tc.after) }
			})
			f.host.set(func(h *fakeHost) { h.wall = h.wall.Add(tc.before - tc.after) })
			if err := o.do(o.tick); err != nil {
				t.Fatal(err)
			}
			f.host.advance(step + time.Minute)
			mono.advance(step + time.Minute)
			turn(t, o)
			c := candidate(t, o, id)
			checks, applies := blocks.calls()
			if len(checks) != wantChecks || len(checks[wantChecks-1]) != 1 || len(applies) != 0 || c.Attempts != 0 {
				t.Fatalf("checks %+v, applies %+v, attempts %d", checks, applies, c.Attempts)
			}
			m := checks[wantChecks-1][0]
			want := start.Add(tc.before + 24*time.Hour)
			if !m.Needed.Equal(want) || !m.ExpiresAt.Equal(blocks.LeaseNow().Add(24*time.Hour)) || c.Reason != tc.want {
				t.Fatalf("checked %+v, reason %s, want deadline %v and %s", m, c.Reason, want, tc.want)
			}
		})
	}
}

// A duplicate cannot refresh the queue age or move the requested end.
// When a longer request replaces the first, only the wait since that
// replacement counts toward its lifetime.
func TestOwnerJudgesTheEffectiveQueuedRequest(t *testing.T) {
	const ip = "192.0.2.10"
	for _, tc := range []struct {
		name             string
		preview, restart bool
		ttl, need        time.Duration
		want             admission.Reason
	}{
		{"duplicate", false, false, time.Hour, time.Hour, admission.ReasonExistingEffect},
		{"longer", false, false, 65 * time.Minute, 75 * time.Minute, admission.ReasonPendingRecovery},
		{"longer after restart", false, true, 65 * time.Minute, 75 * time.Minute, admission.ReasonPendingRecovery},
		{"preview upgrade", true, false, time.Hour, 70 * time.Minute, admission.ReasonPendingRecovery},
		{"preview upgrade after restart", true, true, time.Hour, 70 * time.Minute, admission.ReasonPendingRecovery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			o, _, mono := policyOwner(t, f, blocks, validPolicy(1))
			start := f.host.now()
			submitBlock := func(name string, ttl time.Duration) {
				t.Helper()
				root := mintNamed(t, o, f, name, ip)
				if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, ttl); err != nil {
					t.Fatal(err)
				}
				if err := o.do(o.drain); err != nil {
					t.Fatal(err)
				}
			}
			if tc.preview {
				respondPreview(t, o, mintNamed(t, o, f, "first", ip), admission.IncidentSecondLifetime)
			} else {
				submitBlock("first", time.Hour)
			}
			f.host.advance(10 * time.Minute)
			mono.advance(10 * time.Minute)
			if err := o.do(o.tick); err != nil {
				t.Fatal(err)
			}
			submitBlock("second", tc.ttl)
			q := queuedCandidates(t, o)
			if len(q) != 1 || q[0].Preview || !q[0].FirstQueued.Equal(start) || q[0].PreviewTTL != tc.ttl {
				t.Fatalf("coalesced queue = %+v", q)
			}
			id, err := q[0].ID()
			if err != nil {
				t.Fatal(err)
			}
			blocks.set(func(b *fakeBlocks) {
				b.held = map[string]time.Time{ip: start.Add(65 * time.Minute)}
			})
			if tc.restart {
				o.Stop()
				o, _, _ = policyOwner(t, f, blocks, validPolicy(1))
			}
			turn(t, o)
			checks, applies := blocks.calls()
			c := candidate(t, o, id)
			if len(checks) != 1 || len(checks[0]) != 1 || !checks[0][0].Needed.Equal(start.Add(tc.need)) || c.Reason != tc.want || len(applies) != 0 {
				t.Fatalf("checks %+v, applies %+v, reason %s, want deadline %v and %s", checks, applies, c.Reason, start.Add(tc.need), tc.want)
			}
			if tc.want == admission.ReasonPendingRecovery {
				if q := queuedCandidates(t, o); len(q) != 1 || q[0].Reason != tc.want || !q[0].FirstQueued.Equal(start) || q[0].Attempts != 0 {
					t.Fatalf("replacement lost its queue position: %+v", q)
				}
			}
		})
	}
}

// Two observations share the finding link. The later one replaces a
// waiting request, so the first check's lease time no longer applies.
func TestOwnerJudgesReplacementWithTheSameFinding(t *testing.T) {
	const ip, peer = "192.0.2.10", "192.0.2.11"
	for _, mode := range []string{"live", "forecast"} {
		t.Run(mode, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.limit = 4
			policy := validPolicy(1)
			policy.DryRun = mode == "forecast"
			o, _, mono := policyOwner(t, f, blocks, policy)
			start := f.host.now()
			id := queuedRequest(t, o, p, f.host, ip, "first", func(r *admission.CandidateRequest) {
				r.PreviewTTL = time.Hour
			})
			blocks.set(func(b *fakeBlocks) { b.refuse[ip] = firewall.BlockRefusedPending })
			turn(t, o)
			checkBlockWaits(t, o, 1, 1)
			f.host.advance(10 * time.Minute)
			mono.advance(10 * time.Minute)
			if err := o.do(o.tick); err != nil {
				t.Fatal(err)
			}
			if got := queuedRequest(t, o, p, f.host, ip, "second", func(r *admission.CandidateRequest) {
				r.PreviewTTL = 2 * time.Hour
			}); got != id {
				t.Fatalf("replacement changed candidate from %s to %s", id, got)
			}
			other, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, peer)
			blocks.set(func(b *fakeBlocks) {
				delete(b.refuse, ip)
				b.held = map[string]time.Time{ip: start.Add(2 * time.Hour)}
			})
			turn(t, o)
			c := candidate(t, o, id)
			if c.State != admission.StateQueued || c.Reason != admission.ReasonPendingRecovery || c.Attempts != 0 || !c.FirstQueued.Equal(start) {
				t.Fatalf("short block answered the replacement: %+v", c)
			}
			want := admission.StateVerified
			if policy.DryRun {
				want = admission.StateDryRun
			}
			if got := candidate(t, o, other); got.State != want {
				t.Fatalf("other candidate = %s, want %s", got.State, want)
			}
			blocks.set(func(b *fakeBlocks) { b.held[ip] = start.Add(130*time.Minute - 30*time.Second) })
			f.host.advance(time.Minute)
			mono.advance(time.Minute)
			turn(t, o)
			c = candidate(t, o, id)
			if policy.DryRun {
				if c.State != admission.StateDryRun || forecastOf(t, o).picks[admission.PredictExistingActual] != 1 {
					t.Fatalf("forecast at repeat boundary = %+v", c)
				}
			} else if c.Reason != admission.ReasonExistingEffect || c.Attempts != 0 {
				t.Fatalf("live at repeat boundary = %+v", c)
			}
			checkBlockWaits(t, o, 0, 0)
		})
	}
}

package admissionowner

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// Startup ends earlier incident requests because the selectors may have
// changed. The refusal still describes a preview, even under a live owner.
func TestIncidentWeekAcrossRestart(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks := newFakeBlocks()
	old := stepOwner(t, f, &actionSink{}, blocks, validPolicy(1))
	preview := mintNamed(t, old, f, "old", "192.0.2.61")
	respondPreview(t, old, preview, 7*day)
	q := queuedCandidates(t, old)
	if len(q) != 1 || !q[0].Preview {
		t.Fatalf("want a queued preview before restart, got %+v", q)
	}
	id, err := q[0].ID()
	if err != nil {
		t.Fatal(err)
	}
	old.Stop()

	sink := &actionSink{}
	opts := executeOptions(f, blocks)
	opts.Policy, opts.WriteAudit = (&policyReader{p: validPolicy(1)}).read, sink.write
	o := f.start(opts)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	root := mintNamed(t, o, f, "new", "192.0.2.62")
	if !checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, admission.EntryIncidentSpray, 7*day) {
		t.Fatal("new spray block left to legacy")
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if c := candidate(t, o, id); !c.Preview || c.PreviewTTL != 7*day || c.Attempts != 0 ||
		c.State != admission.StateRefused || c.Reason != admission.ReasonDisabled {
		t.Fatalf("old preview after restart = %+v", c)
	}
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || len(refused) != 1 || refused[admission.FlipIncident7d+" disabled"] != 1 {
		t.Fatalf("want only a labeled startup refusal, got %v, %v", steps, refused)
	}
	_, applied := blocks.calls()
	if len(applied) != 1 || len(applied[0]) != 1 || applied[0][0].IP != targetOf(root) || !applied[0][0].ExpiresAt.Equal(f.host.now().Add(7*day)) {
		t.Fatalf("want only the new week block, got %+v", applied)
	}
}

// Once the scan has run, the incident cannot extend it. A fresh request
// after the scan block lapses must still get the full week.
func TestIncidentWeekAfterScanAttempt(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks := newFakeBlocks()
	o, _, mono := policyOwner(t, f, blocks, validPolicy(1))
	turn(t, o)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	const ip = "192.0.2.63"
	submit := func(root admission.Evidence, entry admission.Entry, ttl time.Duration) {
		t.Helper()
		if !checks.AnswerRoot(admission.KindBlockIP, ip, root, entry, ttl) {
			t.Fatalf("%v left to legacy", entry)
		}
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
		turn(t, o)
	}
	root := mintNamed(t, o, f, "scan", ip)
	submit(root, admission.EntryScan, day)
	submit(root, admission.EntryIncident, 7*day)
	_, applied := blocks.calls()
	if len(applied) != 1 || len(applied[0]) != 1 || applied[0][0].IP != ip || !applied[0][0].ExpiresAt.Equal(f.host.now().Add(day)) {
		t.Fatalf("want the original scan block, got %+v", applied)
	}
	if counts := refusedCounts(o); counts[admission.ReasonExistingEffect] != 1 {
		t.Fatalf("late week request refusals = %v", counts)
	}
	f.host.advance(day + time.Second)
	mono.advance(day + time.Second)
	turn(t, o)
	submit(mintNamed(t, o, f, "retry", ip), admission.EntryIncident, 7*day)
	_, applied = blocks.calls()
	if len(applied) != 2 || len(applied[1]) != 1 || applied[1][0].IP != ip || !applied[1][0].ExpiresAt.Equal(f.host.now().Add(7*day)) {
		t.Fatalf("want a week on retry, got %+v", applied)
	}
}

type weekBlocker struct {
	funnelBlocker
	ttl time.Duration
}

func (b *weekBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	b.ttl = ttl
	return b.funnelBlocker.BlockIP(ip, reason, ttl)
}

func TestIncidentWeekFallsBackBeforeHandoff(t *testing.T) {
	for _, mode := range []string{"policy hold", "engine outage"} {
		t.Run(mode, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := executeOptions(f, blocks)
			var offline atomic.Bool
			opts.Blocks = func() BlockEngine {
				if offline.Load() {
					return nil
				}
				return blocks
			}
			reader := &policyReader{p: validPolicy(1)}
			opts.Policy = reader.read
			o := f.start(opts)
			turn(t, o)
			checks.SetResponseAdmission(checks.AdmitFindings(o))
			t.Cleanup(func() { checks.SetResponseAdmission(nil) })
			legacy := &weekBlocker{}
			checks.SetIPBlocker(legacy)
			t.Cleanup(func() { checks.SetIPBlocker(nil) })
			t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
			cfg := &config.Config{StatePath: f.statePath}
			cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
			cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
			root := mintNamed(t, o, f, "fallback", "192.0.2.64")
			if live, executes := o.ExecutesBlock(admission.EntryIncident, 7*day); !live || !executes {
				t.Fatal("owner did not take week blocks before the interruption")
			}
			if mode == "policy hold" {
				p := validPolicy(2)
				p.BlockExpiry = 0
				reader.publish(p)
				turn(t, o)
			} else {
				offline.Store(true)
			}
			result, err := checks.ApplyBlock(cfg, checks.ApplyBlockRequest{
				IP: targetOf(root), Source: checks.BlockSourceIncident, Root: root, Entry: admission.EntryIncident, TTL: 7 * day,
			})
			if err != nil || result.Outcome != firewall.BlockOutcomeLive ||
				len(legacy.addresses) != 1 || legacy.addresses[0] != targetOf(root) || legacy.ttl != 7*day {
				t.Fatalf("want one live legacy week block, got %v, %v, %+v", result.Outcome, err, legacy)
			}
		})
	}
}

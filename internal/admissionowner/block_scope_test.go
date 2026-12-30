package admissionowner

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// queuedRequest queues a block of addr from a root observed now, with
// edit applied to the request before it is enqueued.
func queuedRequest(t testing.TB, o *Owner, p *admission.Producer, host *fakeHost, addr, cursor string, edit func(*admission.CandidateRequest)) admission.CandidateID {
	t.Helper()
	host.mu.Lock()
	now := host.wall
	host.mu.Unlock()
	var id admission.CandidateID
	if err := o.do(func() error {
		target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
		if err != nil {
			return err
		}
		e, err := p.Mint(admission.EvidenceInput{
			Check: "ssh_brute", Attribution: admission.AttributionPeer, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
			Observation: admission.ObservationRef{Stream: "log:sshd_log", Cursor: cursor, Version: 1},
			ObservedAt:  now, Parser: admission.ParserRef{Name: "sshd", Version: 1}, Target: target,
		})
		if err != nil {
			return err
		}
		if _, err = o.ledger.PublishEvidence(e); err != nil {
			return err
		}
		ep, err := admission.ParseEpisodeID("00000000000000000000000000000001")
		if err != nil {
			return err
		}
		req := admission.CandidateRequest{Kind: admission.KindBlockIP, Target: target, Episode: ep, Generation: 1, Primary: e.ID()}
		if edit != nil {
			edit(&req)
		}
		c, _, err := o.ledger.Enqueue(req)
		if err != nil {
			return err
		}
		id, err = c.ID()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// One reading answers both questions a funnel asks: whether admission
// runs blocks at all, and whether it runs this entry's block of this
// lifetime. Zero lifetime is the entry's own.
func TestOwnerExecutesBlocksPerEntryAndLifetime(t *testing.T) {
	f := newOwnerFixture(t)
	p := validPolicy(1)
	p.ExecutableEntries = []admission.Entry{admission.EntryScan, admission.EntryIncident}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	turn(t, o)
	for _, tc := range []struct {
		entry    admission.Entry
		lifetime time.Duration
		executes bool
	}{
		{admission.EntryScan, 0, true},
		{admission.EntryIncident, 24 * time.Hour, true},
		{admission.EntryIncident, 7 * 24 * time.Hour, true},
		{admission.EntryIncident, admission.LongLifetime, false},
		// The entry list still decides first.
		{admission.EntryIncidentSpray, 7 * 24 * time.Hour, false},
		{admission.EntryScan, 720 * time.Hour, false},
		{admission.EntryCentral, 24 * time.Hour, false},
	} {
		if live, executes := o.ExecutesBlock(tc.entry, tc.lifetime); !live || executes != tc.executes {
			t.Errorf("ExecutesBlock(%v, %v) = %v, %v; want true, %v", tc.entry, tc.lifetime, live, executes, tc.executes)
		}
	}
	o.Stop()
	if live, executes := o.ExecutesBlock(admission.EntryScan, 0); live || executes {
		t.Fatal("a stopped owner still executes blocks")
	}
}

// A block a funnel left to admission stays admission's
// after a reload lowers the lease below its lifetime. A preview-stamped
// block of the same turn is only previewed, since legacy applied it.
func TestOwnerExecutesStampedClassAfterLeaseDrop(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, r, _ := policyOwner(t, f, blocks, validPolicy(1))
	turn(t, o)
	owned := queuedRequest(t, o, p, f.host, "192.0.2.30", "offset=30", func(req *admission.CandidateRequest) { req.PreviewTTL = 24 * time.Hour })
	previewed := queuedRequest(t, o, p, f.host, "192.0.2.31", "offset=31", func(req *admission.CandidateRequest) { req.Preview = true })
	lower := validPolicy(2)
	lower.BlockExpiry = time.Hour
	r.publish(lower)
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != "192.0.2.30" {
		t.Fatalf("applies = %+v; want only the owned block", applies)
	}
	if c := candidate(t, o, owned); c.State != admission.StateVerified {
		t.Fatalf("owned = %+v", c)
	}
	if c := candidate(t, o, previewed); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("previewed = %+v; a preview-stamped block ran", c)
	}
}

// The scope lists the entries admission can execute, whatever the
// configuration switches. A switched-off entry missing from the status
// list stays admission's to refuse, so legacy never applies it.
func TestOwnerExecutesEntryOutsideBlockEntries(t *testing.T) {
	f := newOwnerFixture(t)
	p := validPolicy(1)
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
		return []admission.Entry{admission.EntryScan}, nil, nil
	}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	turn(t, o)
	if live, executes := o.ExecutesBlock(admission.EntryChallengeTimeout, time.Hour); !live || !executes {
		t.Fatalf("ExecutesBlock(challenge timeout) = %v, %v; want true, true", live, executes)
	}
}

// An incident block with incident blocking switched off is taken from
// legacy and refused by the live configuration: neither path blocks it.
func TestDisabledEntryBlockIsTakenAndRefused(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	cfg := &config.Config{StatePath: f.statePath}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs, cfg.AutoResponse.BlockExpiry = true, true, "24h"
	cfg.Incidents.AutoBlock.Enabled = false
	p := validPolicy(1)
	// Status and enablement read the real switches, as the daemon does.
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
		var out []admission.Entry
		for _, e := range []admission.Entry{admission.EntryScan, admission.EntryChallengeTimeout, admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryCentral} {
			if checks.AutomaticResponseAllowed(cfg, admission.KindBlockIP, e, "ssh_brute") {
				out = append(out, e)
			}
		}
		return out, nil, nil
	}
	p.Allows = func(c admission.Candidate, _ func() []admission.Evidence) bool {
		return checks.AutomaticResponseAllowed(cfg, c.Key.Kind, c.Entry, c.Check)
	}
	o, _, _ := policyOwner(t, f, blocks, p)
	turn(t, o)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	blocker := &funnelBlocker{}
	checks.SetIPBlocker(blocker)
	t.Cleanup(func() { checks.SetIPBlocker(nil) })
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))

	finding := sshFinding(f.host.now(), "offset=incident", alert.High)
	finding.SourceIP = "192.0.2.40"
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	_, err = checks.ApplyBlock(cfg, checks.ApplyBlockRequest{
		IP: targetOf(root), EngineReason: "CSM incident: brute force", Reason: "incident brute force",
		TTL: time.Hour, Source: checks.BlockSourceIncident, Root: root, Entry: admission.EntryIncident,
	})
	if !errors.Is(err, checks.ErrBlockTakenByAdmission) || len(blocker.addresses) != 0 {
		t.Fatalf("switched-off incident block: err %v, legacy blocks %v; want it left to admission", err, blocker.addresses)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	queued := queuedCandidates(t, o)
	if len(queued) != 1 {
		t.Fatalf("queued = %+v, want the incident block", queued)
	}
	id, err := queued[0].ID()
	if err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateRefused || c.Reason != admission.ReasonDisabled || c.Attempts != 0 {
		t.Fatalf("switched-off incident block = %s/%s, attempts %d; want refused as disabled", c.State, c.Reason, c.Attempts)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("admission applied %+v", applies)
	}
}

// A preview handed to a live owner keeps its stamp through the ingress
// and the drain, and the owner only previews it.
func TestRespondPreviewQueuesStampedPreview(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, validPolicy(1))
	turn(t, o)
	finding := sshFinding(f.host.now(), "offset=preview", alert.High)
	finding.SourceIP = "192.0.2.41"
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.RespondPreview(admission.KindBlockIP, targetOf(root), root, 0); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	queued := queuedCandidates(t, o)
	if len(queued) != 1 || !queued[0].Preview {
		t.Fatalf("queued = %+v, want one preview-stamped block", queued)
	}
	id, err := queued[0].ID()
	if err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("a preview-stamped block was applied: %+v", applies)
	}
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("preview = %+v; want it previewed, never attempted", c)
	}
}

// A range handed over as a preview keeps its stamp, as an address block
// does.
func TestRespondPreviewStampsRange(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	turn(t, o)
	finding := sshFinding(f.host.now(), "offset=range-preview", alert.High)
	finding.SourceIP = "198.51.100.7"
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.RespondPreview(admission.KindBlockSubnet, "198.51.100.0/24", root, admission.EntryMailSubnet); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	queued := queuedCandidates(t, o)
	if len(queued) != 1 || queued[0].Key.Kind != admission.KindBlockSubnet || !queued[0].Preview {
		t.Fatalf("queued = %+v, want one preview-stamped range", queued)
	}
}

func TestRefusedRangePreviewHasNoAddressFlip(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	turn(t, o)
	root := mintAt(t, o, f, "offset=wrong-entry", "198.51.100.7")
	err := o.RespondPreview(admission.KindBlockSubnet, "198.51.100.0/24", root, admission.EntryScan, time.Hour)
	if reason, _ := admission.ReasonOf(err); reason != admission.ReasonAttribution {
		t.Fatalf("range through the scan entry: %v, want attribution refusal", err)
	}
	rows := previewRows(t, o, f.host.now())
	if flip, ok := rows["scan refused attribution"]; !ok || flip != "" {
		t.Fatalf("refusal rows = %v, want an unlabeled scan refusal", rows)
	}
}

// A live owner previews a block outside its rollout even after a reload
// adds that entry to the rollout.
func TestEntryOutsideRolloutStaysPreview(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = []admission.Entry{admission.EntryIncident}
	o, r, _ := policyOwner(t, f, blocks, policy)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	turn(t, o)
	finding := sshFinding(f.host.now(), "offset=preview", alert.High)
	finding.SourceIP = "192.0.2.41"
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	if checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, 0) {
		t.Fatal("owner took the scan block outside its rollout")
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	queued := queuedCandidates(t, o)
	if len(queued) != 1 || !queued[0].Preview {
		t.Fatalf("queued = %+v, want one preview-stamped block", queued)
	}
	id, err := queued[0].ID()
	if err != nil {
		t.Fatal(err)
	}
	r.publish(validPolicy(2))
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("a preview-stamped block was applied: %+v", applies)
	}
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("preview = %+v; want it previewed, never attempted", c)
	}
}

// The installed scope keeps its own entry list: a publisher that edits
// the slice it published changes nothing until a reload, which refuses a
// different list at the same epoch.
func TestInstalledBlockScopeOwnsItsEntryList(t *testing.T) {
	f := newOwnerFixture(t)
	p := validPolicy(1)
	p.ExecutableEntries = []admission.Entry{admission.EntryScan}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	p.ExecutableEntries[0] = admission.EntryCentral
	if _, executes := o.ExecutesBlock(admission.EntryScan, 0); !executes {
		t.Error("publisher changed the installed scope without a reload")
	}
	if err := o.Reload(); !errors.Is(err, ErrPolicy) {
		t.Fatalf("reload with different entries at the same epoch = %v, want ErrPolicy", err)
	}
}

// A derived block with no entry is answered through the scan entry.
func TestApplyBlockUsesImplicitScanEntry(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=implicit", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StatePath: f.statePath}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	_, err = checks.ApplyBlock(cfg, checks.ApplyBlockRequest{IP: targetOf(root), TTL: time.Hour, Root: root})
	if !errors.Is(err, checks.ErrBlockTakenByAdmission) || o.ingress.Len() != 1 {
		t.Fatalf("implicit entry: err %v, queued %d, want the block accepted", err, o.ingress.Len())
	}
}

// In dry run a block left to legacy is forecast and never charged.
func TestDryRunForecastsBlockLeftToLegacy(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), dryPolicy(1))
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=forecast", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	if checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, time.Hour) {
		t.Fatal("dry run took a legacy block")
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if fc := forecastOf(t, o); fc == nil || fc.picks[admission.PredictCapacityAdmit] != 1 || liveUsed(t, o) != 0 {
		t.Fatalf("want one forecast admission and no live charge, got %+v", fc)
	}
}

// The selected scan block must survive a queued incident preview for the same
// address, even when the incident response is disabled before execution.
func TestScanBlockRunsAfterIncidentPreview(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	p := validPolicy(1)
	o, r, _ := policyOwner(t, f, blocks, p)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	turn(t, o)
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=shared", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	if checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, admission.LongLifetime) {
		t.Fatal("long incident block was taken")
	}
	if !checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, time.Hour) {
		t.Fatal("short scan block was left to legacy")
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	p.Epoch++
	p.Allows = func(c admission.Candidate, _ func() []admission.Evidence) bool { return c.Entry == admission.EntryScan }
	r.publish(p)
	turn(t, o)
	_, applied := blocks.calls()
	if len(applied) != 1 || len(applied[0]) != 1 || applied[0][0].IP != targetOf(root) ||
		!applied[0][0].ExpiresAt.Equal(blocks.LeaseNow().Add(time.Hour)) {
		t.Fatalf("want one scan block for one hour, got %+v", applied)
	}
}

// The week step of an incident ladder is admission's own under a day-long
// lease. A scan block of the same finding waiting with it, in either order,
// gives one block that lasts the week.
func TestWeekIncidentBlockOutlastsItsScanBlock(t *testing.T) {
	const week = 7 * 24 * time.Hour
	for _, tc := range []struct {
		name  string
		first admission.Entry
	}{
		{"incident first", admission.EntryIncident},
		{"scan first", admission.EntryScan},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			o, _, _ := policyOwner(t, f, blocks, validPolicy(1))
			checks.SetResponseAdmission(checks.AdmitFindings(o))
			t.Cleanup(func() { checks.SetResponseAdmission(nil) })
			turn(t, o)
			root, err := mintFinding(o, sshFinding(f.host.now(), "offset=week", alert.High))
			if err != nil {
				t.Fatal(err)
			}
			lifetime := map[admission.Entry]time.Duration{admission.EntryIncident: week, admission.EntryScan: time.Hour}
			second := admission.EntryScan
			if tc.first == admission.EntryScan {
				second = admission.EntryIncident
			}
			for _, entry := range []admission.Entry{tc.first, second} {
				if !checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, entry, lifetime[entry]) {
					t.Fatalf("%v block of %v was left to legacy", entry, lifetime[entry])
				}
			}
			if err = o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			turn(t, o)
			_, applied := blocks.calls()
			if len(applied) != 1 || len(applied[0]) != 1 || applied[0][0].IP != targetOf(root) ||
				!applied[0][0].ExpiresAt.Equal(blocks.LeaseNow().Add(week)) {
				t.Fatalf("want one block for a week, got %+v", applied)
			}
		})
	}
}

// A served live preview never stale-refuses a later executable block for
// its address: admission never blocked it, so nothing ended for the stale
// rule to protect. Legacy dropped its spray entry once the block was taken.
func TestScanBlockRunsAfterServedPreview(t *testing.T) {
	for _, tc := range []struct {
		name    string
		earlier time.Duration
	}{
		{"equal observation", 0},
		{"earlier observation", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			o, _, _ := policyOwner(t, f, blocks, validPolicy(1))
			checks.SetResponseAdmission(checks.AdmitFindings(o))
			t.Cleanup(func() { checks.SetResponseAdmission(nil) })
			turn(t, o)
			at := f.host.now()
			spray, err := mintFinding(o, sshFinding(at, "offset=spray", alert.High))
			if err != nil {
				t.Fatal(err)
			}
			if err = o.RespondPreview(admission.KindBlockIP, targetOf(spray), spray, admission.EntryScan, time.Hour); err != nil {
				t.Fatal(err)
			}
			if err = o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			queued := queuedCandidates(t, o)
			if len(queued) != 1 || !queued[0].Preview {
				t.Fatalf("queued = %+v, want one preview", queued)
			}
			id, err := queued[0].ID()
			if err != nil {
				t.Fatal(err)
			}
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateDryRun {
				t.Fatalf("preview = %+v, want it served as a dry run", c)
			}
			root, err := mintFinding(o, sshFinding(at.Add(-tc.earlier), "offset=brute", alert.High))
			if err != nil {
				t.Fatal(err)
			}
			if !checks.AnswerRoot(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, time.Hour) {
				t.Fatal("executable scan block was left to legacy")
			}
			if err = o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			turn(t, o)
			_, applied := blocks.calls()
			if len(applied) != 1 || len(applied[0]) != 1 || applied[0][0].IP != targetOf(root) {
				t.Fatalf("want the scan block applied once after the preview, got %+v", applied)
			}
		})
	}
}

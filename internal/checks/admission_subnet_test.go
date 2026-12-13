package checks

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// The registry, not a check name, says which checks feed a
// subnet response and through which entry; a subnet summary never
// authorizes a single-address block and always carries evidence.
func TestSubnetResponsesComeFromTheRegistry(t *testing.T) {
	for check, want := range map[string]admission.Entry{
		"mail_subnet_spray": admission.EntryMailSubnet, "smtp_subnet_spray": admission.EntryMailSubnet,
		"http_asn_crawl": admission.EntryASNCrawl, "mail_bruteforce": 0, "wp_login_bruteforce": 0,
	} {
		if got := ResponsePolicyFor(check).Subnet; got != want {
			t.Errorf("%s subnet entry = %s, want %s", check, got, want)
		}
	}
	for name, p := range map[string]ResponsePolicy{
		"a subnet check that blocks an address": {Subnet: admission.EntryMailSubnet, Block: BlockAlways, Evidence: admission.FamilyMail, Basis: admission.BasisLocal},
		"a subnet check without evidence":       {Subnet: admission.EntryMailSubnet},
		"an entry that is no subnet path":       {Subnet: admission.EntryCentral, Evidence: admission.FamilyMail, Basis: admission.BasisLocal},
	} {
		if err := validateResponsePolicy([]CheckInfo{{Name: "x_check", Response: p}}); err == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
}

// Every derived entry wraps checks a root producer publishes, under an
// entry other than the scan's, and registers on the production policy.
func TestDerivedEntriesWrapPublishedRoots(t *testing.T) {
	published := map[string]bool{}
	for _, p := range ProducerTable() {
		for _, check := range p.Spec.Checks {
			published[check] = true
		}
	}
	reg, err := admission.NewRegistry(AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[admission.Entry]bool{}
	for _, spec := range DerivedEntries() {
		if spec.Entry == admission.EntryScan || entries[spec.Entry] {
			t.Errorf("%s: entry %s is not a single derived entry", spec.ID, spec.Entry)
		}
		entries[spec.Entry] = true
		for _, check := range spec.Checks {
			if !published[check] {
				t.Errorf("%s wraps %s, which no producer publishes", spec.ID, check)
			}
		}
		if _, err := reg.Register(spec); err != nil {
			t.Errorf("%s: %v", spec.ID, err)
		}
	}
	for _, e := range []admission.Entry{admission.EntryMailSubnet, admission.EntryASNCrawl, admission.EntryNetblock} {
		if !entries[e] {
			t.Errorf("no producer binds %s", e)
		}
	}
}

func sprayFinding(constituents int) alert.Finding {
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	f := alert.Finding{
		Check: "mail_subnet_spray", Severity: alert.Critical, Message: "Mail password spray", CIDRs: []string{"198.51.100.0/24"},
		Observation: alert.Observation{Producer: string(ProducerMailJournal), Stream: "maillog", Cursor: "crossing", ObservedAt: at},
	}
	for i := 0; i < constituents; i++ {
		f.SprayConstituents = append(f.SprayConstituents, alert.SprayConstituent{
			Address: fmt.Sprintf("198.51.100.%d", i+1), LastSeen: at.Add(-time.Duration(constituents-i) * time.Second),
			Observation: alert.Observation{Producer: string(ProducerMailJournal), Stream: "maillog", Cursor: fmt.Sprintf("line-%02d", i+1), ObservedAt: at.Add(-time.Duration(constituents-i) * time.Second)},
			Attribution: admission.AttributionPeer,
		})
	}
	return f
}

// A spray can mint several roots before submitting any. Identify each
// submission by the evidence it actually carries.
func withSprayAdmission(t *testing.T) *fakeAdmission {
	t.Helper()
	a := withAdmission(t)
	a.mint = func(f alert.Finding) admission.Evidence { return realRoot(t, f) }
	return a
}

// A subnet spray asks admission to block its prefix through the mail
// subnet entry, one root per counted address, newest first and at most as
// many as a candidate holds; a prefix the legacy path already blocked is
// still asked for.
func TestMailSprayAsksAdmissionForItsSubnet(t *testing.T) {
	a := withSprayAdmission(t)
	blocker := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	AutoBlockIPs(cfg, []alert.Finding{sprayFinding(admission.MaxRoots + 4)})
	AutoBlockIPs(cfg, []alert.Finding{sprayFinding(1)})
	got := a.responses()
	if len(got) != admission.MaxRoots+1 || len(blocker.blockedSubnet) != 1 {
		t.Fatalf("%d responses, legacy subnets %v", len(got), blocker.blockedSubnet)
	}
	for i, c := range got[:admission.MaxRoots] {
		want := respondCall{kind: admission.KindBlockSubnet, check: "mail_subnet_spray", target: "198.51.100.0/24", cursor: fmt.Sprintf("line-%02d", admission.MaxRoots+4-i), via: admission.EntryMailSubnet, rooted: true, preview: true}
		if c != want {
			t.Fatalf("response %d = %+v, want %+v", i, c, want)
		}
	}
	if last := got[admission.MaxRoots]; last.cursor != "line-01" || last.target != "198.51.100.0/24" {
		t.Fatalf("already blocked prefix: %+v", last)
	}
}

// Each root is the counted address as its tracker read it, not the spray:
// the evidence names the address and the response names the prefix that
// holds it.
func TestMailSprayRootsNameTheirAddresses(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, nil)
	var roots []string
	a.mint = func(f alert.Finding) admission.Evidence {
		roots = append(roots, f.SourceIP+"/"+f.Attribution.String())
		return admission.Evidence{}
	}
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(3)})
	want := []string{"198.51.100.3/peer", "198.51.100.2/peer", "198.51.100.1/peer"}
	if fmt.Sprint(roots) != fmt.Sprint(want) {
		t.Fatalf("roots %v, want %v", roots, want)
	}
	for _, c := range a.responses() {
		if c.target != "198.51.100.0/24" {
			t.Fatalf("response target %q, want the prefix", c.target)
		}
	}
}

// A spray recorded before its constituents were kept names no address of
// its own; the funnel still hands it over and admission refuses it.
func TestMailSprayWithoutConstituentsAnswersItsOwnObservation(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(0)})
	want := []respondCall{{kind: admission.KindBlockSubnet, check: "mail_subnet_spray", target: "198.51.100.0/24", cursor: "crossing", via: admission.EntryMailSubnet, rooted: true, preview: true}}
	if got := a.responses(); !sameResponses(got, want) {
		t.Fatalf("responses = %+v", got)
	}
}

// A Critical crawl asks admission to block each of its subnets through the
// crawl entry, as a mail spray does, before legacy's own guards: a subnet
// touching infra space is asked for too, so admission records its
// collateral answer, and legacy still skips it.
func TestCrawlAsksAdmissionPerSubnet(t *testing.T) {
	a := withAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.InfraIPs = []string{"203.0.113.9"}
	AutoBlockIPs(cfg, []alert.Finding{{Check: "http_asn_crawl", Severity: alert.Critical, Message: "crawl", CIDRs: []string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"}}})
	want := []respondCall{
		{kind: admission.KindBlockSubnet, check: "http_asn_crawl", target: "198.51.100.0/24", via: admission.EntryASNCrawl, rooted: true, preview: true},
		{kind: admission.KindBlockSubnet, check: "http_asn_crawl", target: "203.0.113.0/24", via: admission.EntryASNCrawl, rooted: true, preview: true},
		{kind: admission.KindBlockSubnet, check: "http_asn_crawl", target: "192.0.2.0/24", via: admission.EntryASNCrawl, rooted: true, preview: true},
	}
	if got := a.responses(); !sameResponses(got, want) {
		t.Fatalf("responses = %+v", got)
	}
	if !slices.Equal(b.blockedSubnet, []string{"198.51.100.0/24", "192.0.2.0/24"}) {
		t.Fatalf("legacy subnets %v, want all but the infra subnet", b.blockedSubnet)
	}
}

// A netblock escalation rests on past blocks, not on a root admission could
// answer: it is handed to admission without one and refused there until
// range corroboration exists.
func TestNetblockAsksAdmissionWithoutARoot(t *testing.T) {
	a := withAdmission(t)
	cfg := netblockWindowConfig(t)
	blocker := newNetblockBlocker()
	blocker.live["198.51.100.37"] = struct{}{}
	blocker.live["198.51.100.144"] = struct{}{}
	swapBlocker(t, blocker)
	AutoBlockIPs(cfg, bruteForceFrom("198.51.100.158"))
	var netblock []respondCall
	for _, c := range a.responses() {
		if c.via == admission.EntryNetblock {
			netblock = append(netblock, c)
		}
	}
	if len(blocker.subnets) != 1 || len(netblock) != 1 || netblock[0] != (respondCall{kind: admission.KindBlockSubnet, via: admission.EntryNetblock}) {
		t.Fatalf("legacy subnets %v, netblock responses %+v", blocker.subnets, netblock)
	}
}

// While admission applies netblock ranges itself, legacy neither blocks a
// range nor hands it over without a root. Admission applying other entries
// leaves the range to legacy.
func TestNetblockLeftToAdmissionWhileItExecutes(t *testing.T) {
	for _, owned := range []bool{false, true} {
		t.Run(fmt.Sprintf("owned=%v", owned), func(t *testing.T) {
			a := withAdmission(t)
			a.executes = true
			a.entries = []admission.Entry{admission.EntryChallengeTimeout}
			if owned {
				a.entries = append(a.entries, admission.EntryNetblock)
			}
			cfg := netblockWindowConfig(t)
			blocker := newNetblockBlocker()
			blocker.live["198.51.100.37"] = struct{}{}
			blocker.live["198.51.100.144"] = struct{}{}
			swapBlocker(t, blocker)
			AutoBlockIPs(cfg, bruteForceFrom("198.51.100.158"))
			netblock := 0
			for _, c := range a.responses() {
				if c.via == admission.EntryNetblock {
					netblock++
				}
			}
			if _, ok := blocker.live["198.51.100.158"]; !ok {
				t.Fatal("legacy did not block the address")
			}
			if want := map[bool]int{false: 1, true: 0}[owned]; len(blocker.subnets) != want || netblock != want {
				t.Fatalf("legacy subnets %v, netblock responses %d, want %d of each", blocker.subnets, netblock, want)
			}
		})
	}
}

// The legacy hourly budget cannot hide later selected crawl subnets
// from admission. Legacy still applies only the first block it can fund.
func TestCrawlAsksAdmissionAfterLegacyBudgetIsSpent(t *testing.T) {
	a := withAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.AutoResponse.MaxBlocksPerHour = 1
	cidrs := []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"}
	AutoBlockIPs(cfg, []alert.Finding{{Check: "http_asn_crawl", Severity: alert.Critical, CIDRs: cidrs}})
	got := a.responses()
	if len(got) != len(cidrs) || len(b.blockedSubnet) != 1 || b.blockedSubnet[0] != cidrs[0] {
		t.Fatalf("responses=%+v legacy subnets=%v", got, b.blockedSubnet)
	}
	for i, c := range got {
		if c.kind != admission.KindBlockSubnet || c.target != cidrs[i] || c.via != admission.EntryASNCrawl {
			t.Fatalf("response %d = %+v", i, c)
		}
	}
}

func TestMailSprayHandsProtectedPrefixToAdmission(t *testing.T) {
	for _, executing := range []bool{false, true} {
		t.Run(fmt.Sprint("executing=", executing), func(t *testing.T) {
			a := withAdmission(t)
			a.executes = executing
			b := withBlocker(t)
			withChallengeList(t, nil)
			cfg := liveAutoBlockConfig(t)
			cfg.InfraIPs = []string{"198.51.100.200"}
			AutoBlockIPs(cfg, []alert.Finding{sprayFinding(1)})
			got := a.responses()
			if len(got) != 1 || got[0].via != admission.EntryMailSubnet || got[0].target != "198.51.100.0/24" || got[0].preview == executing || len(b.blockedSubnet) != 0 {
				t.Fatalf("admission responses %+v, legacy blocks %v", got, b.blockedSubnet)
			}
		})
	}
}

// Evidence failures alone leave a spray with legacy. If any evidence
// mints, the submitted roots decide the range.
func TestSprayRangeWithoutMintedRootStaysLegacy(t *testing.T) {
	refused := &admission.Error{Reason: admission.ReasonAttribution, Cause: admission.CauseKindNotAllowed, Detail: "no parser vouched for the address"}
	for _, tc := range []struct {
		name         string
		constituents int
		failing      string
		legacy       int
	}{
		{"every root fails", 3, "", 1},
		{"no constituents", 0, "", 1},
		{"one root fails", 3, "198.51.100.3", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := withAdmission(t)
			a.executes, a.respondErr = true, &admission.Error{Reason: admission.ReasonCustomerStanding}
			a.mintErrFor = func(f alert.Finding) error {
				if tc.failing == "" || f.SourceIP == tc.failing {
					return refused
				}
				return nil
			}
			blocker := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(tc.constituents)})
			if len(blocker.blockedSubnet) != tc.legacy || (tc.legacy == 1 && blocker.blockedSubnet[0] != "198.51.100.0/24") {
				t.Fatalf("legacy subnets %v, want %d", blocker.blockedSubnet, tc.legacy)
			}
			minted := 0
			if tc.failing != "" {
				minted = tc.constituents - 1
			}
			if got := a.responses(); len(got) != minted {
				t.Fatalf("responses = %+v, want one per minted root", got)
			}
		})
	}
}

// A known edge or an unreachable client is refused for the address itself,
// not for its evidence, so a range holding only such roots is blocked by
// neither path while admission runs or previews blocks.
func TestSprayOfRefusedEdgesBlocksNoRange(t *testing.T) {
	unattributed := &admission.Error{Reason: admission.ReasonAttribution, Cause: admission.CauseKindNotAllowed, Detail: "no parser vouched for the address"}
	unreachable := &admission.Error{Reason: admission.ReasonAttribution, Cause: admission.CauseUnreachable, Detail: "the address is a client behind a trusted proxy"}
	for _, tc := range []struct {
		name         string
		constituents int
		edge         string
		other        error
		preview      bool
	}{
		{"every root an edge", 3, "", proxyPeerRefusal(), false},
		{"no constituents", 0, "", proxyPeerRefusal(), false},
		{"edge beside unattributed roots", 3, "198.51.100.3", unattributed, false},
		{"every root unreachable", 3, "", unreachable, false},
		{"unreachable without constituents", 0, "", unreachable, false},
		{"preview edge without constituents", 0, "", proxyPeerRefusal(), true},
		{"preview unreachable without constituents", 0, "", unreachable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := withAdmission(t)
			a.executes = true
			if tc.preview {
				a.entries = []admission.Entry{admission.EntryScan}
			}
			a.mintErrFor = func(f alert.Finding) error {
				if f.SourceIP == tc.edge {
					return proxyPeerRefusal()
				}
				return tc.other
			}
			blocker := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(tc.constituents)})
			if len(blocker.blockedSubnet) != 0 {
				t.Fatalf("legacy subnets %v, want none", blocker.blockedSubnet)
			}
			if got := a.responses(); len(got) != 0 {
				t.Fatalf("responses = %+v, want none", got)
			}
			if len(a.refused) != max(tc.constituents, 1) {
				t.Fatalf("refusals = %v, want one per observation", a.refused)
			}
		})
	}
}

// A policy change during a spray must not split one range between owners.
func TestSprayRefusalUsesOneAdmissionSnapshot(t *testing.T) {
	a := withAdmission(t)
	a.executes = true
	a.mintErr = proxyPeerRefusal()
	preview := &fakeAdmission{mintErr: proxyPeerRefusal()}
	SetResponseAdmission(scanSwitchAdmission{a, func() { SetResponseAdmission(preview) }})
	b := withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(2)})
	if len(b.blockedSubnet) != 0 || len(a.refused) != 2 || len(preview.refused) != 0 {
		t.Fatalf("legacy blocks %v, live refusals %v, preview refusals %v", b.blockedSubnet, a.refused, preview.refused)
	}
}

// A single refused address protects the whole spray, even when other
// roots could execute, a closed ingress would send them back to legacy, or
// admission only previews the range.
func TestSprayRefusalProtectsMixedRange(t *testing.T) {
	closed := &admission.Error{Reason: admission.ReasonEngineUnavailable}
	for _, tc := range []struct {
		name       string
		refused    int
		cause      admission.Cause
		respondErr error
		preview    bool
	}{
		{"newest edge", admission.MaxRoots, admission.CauseProxyPeer, nil, false},
		{"oldest edge", 0, admission.CauseProxyPeer, nil, false},
		{"edge before closed ingress", admission.MaxRoots, admission.CauseProxyPeer, closed, false},
		{"unreachable after closed ingress", 1, admission.CauseUnreachable, closed, false},
		{"preview edge protects range", admission.MaxRoots, admission.CauseProxyPeer, nil, true},
		{"preview edge after full candidate", 0, admission.CauseProxyPeer, nil, true},
		{"preview unreachable after full candidate", 0, admission.CauseUnreachable, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := withSprayAdmission(t)
			a.executes, a.respondErr = true, tc.respondErr
			if tc.preview {
				a.entries = []admission.Entry{admission.EntryScan}
			}
			f := sprayFinding(admission.MaxRoots + 1)
			refused := &f.SprayConstituents[tc.refused]
			if tc.cause == admission.CauseProxyPeer {
				refused.Observation.Producer = string(ProducerStalwartLog)
				withKnownProxyPrefixes(t, refused.Address+"/32")
			}
			a.mintErrFor = func(root alert.Finding) error {
				if root.SourceIP == refused.Address && tc.cause == admission.CauseUnreachable {
					return proxiedClientRefusal()
				}
				_, _, err := AdmissionEvidence(root)
				return err
			}
			b := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			if len(b.blockedSubnet) != 0 {
				t.Errorf("legacy blocked %v despite refusal", b.blockedSubnet)
			}
			if len(a.refused) != 1 || a.refused[0] != f.Check {
				t.Errorf("refusals %v, want one for %s", a.refused, f.Check)
			}
			got := a.responses()
			if len(got) != admission.MaxRoots {
				t.Fatalf("submitted %d roots, want %d", len(got), admission.MaxRoots)
			}
			for i, call := range got {
				index := admission.MaxRoots - i
				if index <= tc.refused {
					index--
				}
				want := f.SprayConstituents[index].Observation.Cursor
				if !call.preview || call.cursor != want || call.target != f.CIDRs[0] {
					t.Fatalf("root %d = %+v, want preview of %s for %s", i, call, want, f.CIDRs[0])
				}
			}
		})
	}
}

// Failed mints occupy no space in a candidate. Older observations can still
// supply the bounded set of roots for the range.
func TestSprayFillsRootBudgetWithMintedEvidence(t *testing.T) {
	a := withSprayAdmission(t)
	a.executes = true
	f := sprayFinding(2*admission.MaxRoots + 1)
	newestValid := admission.MaxRoots + 1
	valid := make(map[string]bool)
	for _, c := range f.SprayConstituents[:newestValid] {
		valid[c.Address] = true
	}
	a.mintErrFor = func(f alert.Finding) error {
		if valid[f.SourceIP] {
			return nil
		}
		return &admission.Error{Reason: admission.ReasonAttribution, Cause: admission.CauseNoObservation}
	}
	b := withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	got := a.responses()
	if len(b.blockedSubnet) != 0 || len(got) != admission.MaxRoots {
		t.Fatalf("legacy blocks %v, submitted %d roots, want only %d admission roots", b.blockedSubnet, len(got), admission.MaxRoots)
	}
	for i, call := range got {
		if want := f.SprayConstituents[newestValid-1-i].Observation.Cursor; call.cursor != want || call.preview {
			t.Fatalf("root %d = %+v, want live submission for %s", i, call, want)
		}
	}
}

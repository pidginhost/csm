package checks

import (
	"fmt"
	"slices"
	"sort"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// Every producer in the table registers on the production policy, so the
// registry the daemon builds from it at start cannot refuse one.
func TestProducerTableRegistersOnProductionPolicy(t *testing.T) {
	reg, err := admission.NewRegistry(checkpolicy.AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range checkpolicy.ProducerTable() {
		if _, err := reg.Register(p.Spec); err != nil {
			t.Errorf("%s: %v", p.Spec.ID, err)
		}
	}
}

// The table publishes exactly the classified checks whose producers carry
// an address. A check that can carry evidence but has no producer, or a
// producer of a check without evidence, fails here.
func TestProducerTableCoversEveryAddressEvidenceCheck(t *testing.T) {
	published := map[string]bool{}
	for _, p := range checkpolicy.ProducerTable() {
		for _, check := range p.Spec.Checks {
			published[check] = true
		}
	}
	var want, got []string
	for check := range evidencePolicy {
		if !slices.Contains(respondingWithoutAddress, check) {
			want = append(want, check)
		}
	}
	for check := range published {
		got = append(got, check)
	}
	sort.Strings(want)
	sort.Strings(got)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("published checks\n%v\nwant\n%v", got, want)
	}
}

// Each producer names one parser, a token admission accepts, and the
// lookup readers use returns it.
func TestProducerTableParsers(t *testing.T) {
	seen := map[admission.ProducerID]bool{}
	for _, p := range checkpolicy.ProducerTable() {
		if seen[p.Spec.ID] {
			t.Errorf("%s listed twice", p.Spec.ID)
		}
		seen[p.Spec.ID] = true
		name := p.Parser.Name
		valid := len(name) > 0 && len(name) <= 64 && p.Parser.Version > 0
		for i := 0; i < len(name); i++ {
			valid = valid && name[i] >= 0x21 && name[i] <= 0x7e
		}
		if !valid {
			t.Errorf("%s: invalid parser %+v", p.Spec.ID, p.Parser)
		}
		if got, ok := checkpolicy.ProducerParser(p.Spec.ID); !ok || got != p.Parser {
			t.Errorf("%s: lookup = %+v %v, want %+v", p.Spec.ID, got, ok, p.Parser)
		}
	}
	if _, ok := checkpolicy.ProducerParser("no_such_producer"); ok {
		t.Error("an unknown producer has a parser")
	}
}

// Callers get a copy: changing it cannot change what the next caller sees.
func TestProducerTableIsACopy(t *testing.T) {
	first := checkpolicy.ProducerTable()
	first[0].Spec.Checks[0] = "changed"
	first[0].Spec.Claims[0] = admission.ClaimRequestName
	first[0].Parser.Name = "changed"
	second := checkpolicy.ProducerTable()
	if second[0].Spec.Checks[0] == "changed" || second[0].Parser.Name == "changed" || second[0].Spec.Claims[0] == admission.ClaimRequestName {
		t.Fatalf("table changed through a copy: %+v", second[0])
	}
}

// A producer declares only the claim kinds it reads. An extra kind would let
// a later change attach a guessed owner that Mint no longer refuses.
func TestProducerTableDeclaresExactClaimKinds(t *testing.T) {
	account, mailbox := admission.ClaimAccount, admission.ClaimMailbox
	want := map[admission.ProducerID][]admission.ClaimKind{
		checkpolicy.ProducerSSHLog:       {account},
		checkpolicy.ProducerSSHLoginScan: {account},
		checkpolicy.ProducerSSHJournal:   {account},
		checkpolicy.ProducerEximLog:      {account, mailbox},
		checkpolicy.ProducerEximHistory:  {account, mailbox},
		checkpolicy.ProducerMailLog:      {account, mailbox},
		checkpolicy.ProducerMailJournal:  {account, mailbox},
		checkpolicy.ProducerStalwartLog:  {account, mailbox},
		checkpolicy.ProducerDomlogScan:   {admission.ClaimDomain},
		checkpolicy.ProducerModSecLog:    {admission.ClaimRequestName},
	}
	for _, p := range checkpolicy.ProducerTable() {
		if got := p.Spec.Claims; !slices.Equal(got, want[p.Spec.ID]) {
			t.Errorf("%s declares claim kinds %v, want %v", p.Spec.ID, got, want[p.Spec.ID])
		}
	}
}

// A producer declares exactly the attribution kinds its parser reads. Only
// the domlog scan reads forwarded chains, through the HTTP resolver.
func TestProducerTableDeclaresExactAttribution(t *testing.T) {
	peer, http := admission.Attributions(admission.AttributionPeer), admission.Attributions(admission.AttributionHTTPPeer)
	chain := admission.Attributions(admission.AttributionHTTPPeer, admission.AttributionTrustedHTTPChain)
	want := map[admission.ProducerID]admission.AttributionSet{
		checkpolicy.ProducerSSHLog: 0, checkpolicy.ProducerSSHLoginScan: 0, checkpolicy.ProducerPAMSocket: peer,
		checkpolicy.ProducerFTPLog: 0, checkpolicy.ProducerFTPScan: 0, checkpolicy.ProducerEximLog: peer, checkpolicy.ProducerEximHistory: peer,
		checkpolicy.ProducerMailLog: 0, checkpolicy.ProducerStalwartLog: peer, checkpolicy.ProducerCpanelAccessLog: peer, checkpolicy.ProducerCpanelScan: peer,
		checkpolicy.ProducerSSHJournal: peer, checkpolicy.ProducerMailJournal: peer, checkpolicy.ProducerFTPJournal: peer,
		checkpolicy.ProducerAccessLog: http, checkpolicy.ProducerDomlogScan: chain, checkpolicy.ProducerModSecLog: http,
		checkpolicy.ProducerModSecAuditScan: http, checkpolicy.ProducerHAProxyJournal: http,
		// The address haproxy logged is not the one that connected.
		checkpolicy.ProducerHAProxyRewritten: 0,
		// A header any local account writes names the client: no kind.
		checkpolicy.ProducerPHPRelaySpool:  0,
		checkpolicy.ProducerReputationScan: admission.Attributions(admission.AttributionDerived),
		checkpolicy.ProducerConnectionScan: admission.Attributions(admission.AttributionSocketDestination),
	}
	for _, p := range checkpolicy.ProducerTable() {
		if got := p.Spec.Attribution; got != want[p.Spec.ID] {
			t.Errorf("%s declares %b, want %b", p.Spec.ID, got, want[p.Spec.ID])
		}
	}
	if len(checkpolicy.ProducerTable()) != len(want) {
		t.Errorf("table lists %d producers, want %d", len(checkpolicy.ProducerTable()), len(want))
	}
	for _, d := range checkpolicy.DerivedEntries() {
		if d.Attribution != 0 {
			t.Errorf("derived entry %s declares %b; it mints nothing", d.ID, d.Attribution)
		}
	}
}

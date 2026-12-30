package checkpolicy

import (
	"testing"

	"github.com/pidginhost/csm/internal/admission"
)

// peerKind is the attribution kind of a family read from a TCP peer.
var peerKind = admission.Attributions(admission.AttributionPeer)

func TestResponsePolicyRegistryIsValid(t *testing.T) {
	if err := validateResponsePolicy(checkRegistry); err != nil {
		t.Fatal(err)
	}
}

func TestValidateResponsePolicyRejectsContradictions(t *testing.T) {
	cases := map[string]CheckInfo{
		"critical-only without block":   {Name: "x_check", Response: ResponsePolicy{CriticalOnly: true}},
		"challenge and never challenge": {Name: "x_check", Response: ResponsePolicy{ChallengeFirst: true, NeverChallenge: true}},
		"challenge on a dynamic prefix": {Name: "modsec_x_check", Response: ResponsePolicy{ChallengeFirst: true}},
		"unknown eligibility":           {Name: "x_check", Response: ResponsePolicy{Block: BlockEligibility(9)}},
	}
	for name, entry := range cases {
		if err := validateResponsePolicy([]CheckInfo{entry}); err == nil {
			t.Errorf("%s: accepted %+v", name, entry.Response)
		}
	}
}

func TestValidateResponsePolicyRejectsEvidenceContradictions(t *testing.T) {
	cases := map[string]CheckInfo{
		"block without evidence":       {Name: "x_check", Response: ResponsePolicy{Block: BlockAlways}},
		"challenge without evidence":   {Name: "x_check", Response: ResponsePolicy{ChallengeFirst: true}},
		"family without basis":         {Name: "x_check", Response: ResponsePolicy{Evidence: admission.FamilySSH}},
		"intel on a local family":      {Name: "x_check", Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilySSH, Basis: admission.BasisIntel}},
		"compromise from derived":      {Name: "x_check", Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyDerived, Basis: admission.BasisCompromise}},
		"evidence without attribution": {Name: "x_check", Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilySSH, Basis: admission.BasisLocal}},
		"attribution outside its family": {Name: "x_check", Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilySSH, Basis: admission.BasisLocal,
			Attribution: admission.Attributions(admission.AttributionPeer, admission.AttributionHTTPPeer)}},
		"attribution without evidence": {Name: "x_check", Response: ResponsePolicy{Attribution: peerKind}},
		"unknown attribution":          {Name: "x_check", Response: ResponsePolicy{Evidence: admission.FamilySSH, Basis: admission.BasisLocal, Attribution: 1}},
	}
	for name, entry := range cases {
		if err := validateResponsePolicy([]CheckInfo{entry}); err == nil {
			t.Errorf("%s: accepted %+v", name, entry.Response)
		}
	}
	ok := CheckInfo{Name: "x_check", Response: ResponsePolicy{Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: peerKind}}
	if err := validateResponsePolicy([]CheckInfo{ok}); err != nil {
		t.Errorf("evidence without a response policy refused: %v", err)
	}
}

// A subnet summary never authorizes a single-address block and always
// carries evidence.
func TestValidateResponsePolicyRejectsSubnetContradictions(t *testing.T) {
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

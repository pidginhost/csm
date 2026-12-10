package admission

import (
	"errors"
	"strings"
	"testing"
)

// Standing withholds only block work: a block kind, a lookup hit at the
// candidate's own target, and no root with a local or compromise basis.
func TestCustomerWithholdRule(t *testing.T) {
	root := func(b Basis) Evidence { return Evidence{rec: evidenceRecord{Basis: b}} }
	targets := map[Kind]Target{
		KindBlockIP:      mustAddr(t, "192.0.2.30"),
		KindBlockService: mustService(t, "192.0.2.30", "tcp", 22),
		KindBlockSubnet:  mustPrefix(t, "198.51.100.0/24"),
		KindChallenge:    mustAddr(t, "192.0.2.30"),
		KindPromote:      mustAddr(t, "192.0.2.30"),
	}
	rootSets := map[string]struct {
		roots []Evidence
		local bool
	}{
		"intel only":       {[]Evidence{root(BasisIntel)}, false},
		"intel plus local": {[]Evidence{root(BasisIntel), root(BasisLocal)}, true},
		"compromise":       {[]Evidence{root(BasisCompromise)}, true},
		"none":             {nil, false},
	}
	for kind, target := range targets {
		block := kind == KindBlockIP || kind == KindBlockService || kind == KindBlockSubnet
		for name, set := range rootSets {
			for _, hit := range []bool{true, false} {
				var asked Target
				lookup := func(at Target) (string, bool) {
					asked = at
					if hit {
						return "carol", true
					}
					return "", false
				}
				c := Candidate{Key: CandidateKey{Kind: kind, Target: target}}
				account, withhold := CustomerWithhold(c, set.roots, lookup)
				want := block && hit && !set.local
				if withhold != want || (want && account != "carol") || (!want && account != "") {
					t.Errorf("%s, %s roots, hit %v: account %q, withhold %v; want withhold %v", kind, name, hit, account, withhold, want)
				}
				if want && asked != target {
					t.Errorf("%s, %s roots: lookup asked for %s, want %s", kind, name, asked.Key(), target.Key())
				}
			}
		}
	}
}

// The refusal reports the standing reason through ReasonOf and the account
// through errors.As, while its text never names the account.
func TestWithheldForCustomerUnwraps(t *testing.T) {
	var err error = &WithheldForCustomer{Account: "carol"}
	if reason, ok := ReasonOf(err); !ok || reason != ReasonCustomerStanding || reason.Disposition() != DispositionWithheld {
		t.Fatalf("ReasonOf = %s, %v; want %s", reason, ok, ReasonCustomerStanding)
	}
	var w *WithheldForCustomer
	if !errors.As(err, &w) || w.Account != "carol" {
		t.Fatalf("errors.As = %+v", w)
	}
	if msg := err.Error(); strings.Contains(msg, "carol") || !strings.HasPrefix(msg, ReasonCustomerStanding.String()) {
		t.Fatalf("Error() = %q", msg)
	}
}

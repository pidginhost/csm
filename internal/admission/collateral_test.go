package admission

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// Collateral withholds only a range: the lookup is asked about the range's
// own prefix and its answer names what the range covers. No other kind is
// asked about or withheld, whatever the lookup would answer.
func TestCollateralWithholdRule(t *testing.T) {
	targets := map[Kind]Target{
		KindBlockIP:      mustAddr(t, "192.0.2.30"),
		KindBlockService: mustService(t, "192.0.2.30", "tcp", 22),
		KindBlockSubnet:  mustPrefix(t, "198.51.100.0/24"),
		KindChallenge:    mustAddr(t, "192.0.2.30"),
		KindPromote:      mustAddr(t, "192.0.2.30"),
	}
	for kind, target := range targets {
		for _, hit := range []bool{true, false} {
			var asked []netip.Prefix
			lookup := func(p netip.Prefix) (string, bool) {
				asked = append(asked, p)
				if hit {
					return "trusted_proxy", true
				}
				return "", false
			}
			c := Candidate{Key: CandidateKey{Kind: kind, Target: target}}
			what, withhold := CollateralWithhold(c, lookup)
			want := kind == KindBlockSubnet && hit
			if withhold != want || (want && what != "trusted_proxy") || (!want && what != "") {
				t.Errorf("%s, hit %v: what %q, withhold %v; want withhold %v", kind, hit, what, withhold, want)
			}
			if kind != KindBlockSubnet && len(asked) != 0 {
				t.Errorf("%s: lookup asked %v; only a range is asked about", kind, asked)
			}
			if kind == KindBlockSubnet && (len(asked) != 1 || asked[0] != target.Prefix()) {
				t.Errorf("range: lookup asked %v, want once for %s", asked, target.Prefix())
			}
		}
	}
}

// The refusal reports the collateral reason through ReasonOf and what the
// range covers through errors.As and its text.
func TestWithheldForCollateralUnwraps(t *testing.T) {
	var err error = &WithheldForCollateral{What: "verified_bot_range"}
	if reason, ok := ReasonOf(err); !ok || reason != ReasonCollateral || reason.Disposition() != DispositionWithheld {
		t.Fatalf("ReasonOf = %s, %v; want %s", reason, ok, ReasonCollateral)
	}
	var w *WithheldForCollateral
	if !errors.As(err, &w) || w.What != "verified_bot_range" {
		t.Fatalf("errors.As = %+v", w)
	}
	if msg := err.Error(); !strings.HasPrefix(msg, ReasonCollateral.String()+": ") || !strings.Contains(msg, "verified_bot_range") {
		t.Fatalf("Error() = %q", msg)
	}
}

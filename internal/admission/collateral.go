package admission

import "net/netip"

// CollateralLookup names what a block of prefix p would cut off along with
// the attack, such as infrastructure, a verified bot or a trusted proxy. It
// runs under the ledger write transaction: no I/O, no ledger reentry, only
// leaf locks.
type CollateralLookup func(p netip.Prefix) (what string, hit bool)

// WithheldForCollateral is the refusal of a range withheld because it
// covers What. It unwraps to an Error with ReasonCollateral.
type WithheldForCollateral struct{ What string }

func (w *WithheldForCollateral) Error() string { return w.Unwrap().Error() }

func (w *WithheldForCollateral) Unwrap() error {
	return refuse(ReasonCollateral, "the range covers a protected "+w.What)
}

// CollateralWithhold applies the collateral rule to work c: only a range
// is withheld, when lookup names what its prefix covers. An address block
// covers no one but its target, which the mint already judged.
func CollateralWithhold(c Candidate, lookup CollateralLookup) (what string, withhold bool) {
	if c.Key.Kind != KindBlockSubnet {
		return "", false
	}
	if what, hit := lookup(c.Key.Target.Prefix()); hit {
		return what, true
	}
	return "", false
}

package admission

// StandingLookup reports the customer account with trusted standing at
// target: the address (an IPv6 address by its /64) or any address inside
// a prefix. It runs under the ledger write transaction: no I/O, no ledger
// reentry, only leaf locks.
type StandingLookup func(target Target) (account string, ok bool)

// WithheldForCustomer is the refusal of a block withheld for standing. It
// unwraps to an Error with ReasonCustomerStanding; Account never enters a
// ledger record.
type WithheldForCustomer struct{ Account string }

// Error leaves the account out: callers log refusals.
func (w *WithheldForCustomer) Error() string { return w.Unwrap().Error() }

func (w *WithheldForCustomer) Unwrap() error {
	return refuse(ReasonCustomerStanding, "a customer recently used the target for a trusted login")
}

// Block reports whether k blocks traffic: an address, service or prefix
// block. Promotion and challenges are not blocks.
func (k Kind) Block() bool {
	return k == KindBlockIP || k == KindBlockService || k == KindBlockSubnet
}

// CustomerWithhold applies the standing rule to block work c with its
// roots: a block kind, standing at the target, and no root with basis
// Local or Compromise.
func CustomerWithhold(c Candidate, roots []Evidence, lookup StandingLookup) (account string, withhold bool) {
	if !c.Key.Kind.Block() {
		return "", false
	}
	for _, e := range roots {
		if b := e.Basis(); b == BasisLocal || b == BasisCompromise {
			return "", false
		}
	}
	return lookup(c.Key.Target)
}

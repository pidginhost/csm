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

// CustomerWithhold applies the standing rule to block work c: a block
// kind and standing at the target. A range is withheld whatever its roots,
// since it would block the customer along with the attack. An address or
// service block is withheld only when it holds fewer than MaxRoots roots
// and none has basis Local or Compromise. A full root set is never
// withheld, since roots that merge past MaxRoots are dropped and one of
// them may have been local evidence. It asks lookup first and reads the
// roots only on a hit, since most targets have no standing; a root read
// error is returned.
func CustomerWithhold(c Candidate, lookup StandingLookup, roots func() ([]Evidence, error)) (account string, withhold bool, err error) {
	if !c.Key.Kind.Block() || (c.Key.Kind != KindBlockSubnet && len(c.Roots) >= MaxRoots) {
		return "", false, nil
	}
	account, ok := lookup(c.Key.Target)
	if !ok {
		return "", false, nil
	}
	if c.Key.Kind == KindBlockSubnet {
		return account, true, nil
	}
	read, err := roots()
	if err != nil {
		return "", false, err
	}
	for _, e := range read {
		if b := e.Basis(); b == BasisLocal || b == BasisCompromise {
			return "", false, nil
		}
	}
	return account, true, nil
}

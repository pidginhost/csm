package admission

import (
	"errors"
	"strings"
	"testing"
)

// Standing withholds only block work: a block kind and a lookup hit at the
// candidate's own target. An address or service block also needs no root
// with a local or compromise basis; its roots are read only after a hit,
// and a root read error is returned. A range is withheld on a hit whatever
// its roots, which are never read.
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
				reads := 0
				roots := func() ([]Evidence, error) {
					reads++
					return set.roots, nil
				}
				c := Candidate{Key: CandidateKey{Kind: kind, Target: target}}
				account, withhold, err := CustomerWithhold(c, lookup, roots)
				want := block && hit && (kind == KindBlockSubnet || !set.local)
				if err != nil || withhold != want || (want && account != "carol") || (!want && account != "") {
					t.Errorf("%s, %s roots, hit %v: account %q, withhold %v, %v; want withhold %v", kind, name, hit, account, withhold, err, want)
				}
				if block && asked != target {
					t.Errorf("%s, %s roots: lookup asked for %s, want %s", kind, name, asked.Key(), target.Key())
				}
				if wantReads := map[bool]int{true: 1}[block && hit && kind != KindBlockSubnet]; reads != wantReads {
					t.Errorf("%s, %s roots, hit %v: roots read %d times, want %d", kind, name, hit, reads, wantReads)
				}
			}
		}
	}
	damaged := errors.New("root unreadable")
	c := Candidate{Key: CandidateKey{Kind: KindBlockIP, Target: targets[KindBlockIP]}}
	account, withhold, err := CustomerWithhold(c, func(Target) (string, bool) { return "carol", true }, func() ([]Evidence, error) { return nil, damaged })
	if !errors.Is(err, damaged) || withhold || account != "" {
		t.Errorf("root read error: account %q, withhold %v, %v; want the error", account, withhold, err)
	}
	c = Candidate{Key: CandidateKey{Kind: KindBlockSubnet, Target: targets[KindBlockSubnet]}}
	account, withhold, err = CustomerWithhold(c, func(Target) (string, bool) { return "carol", true }, func() ([]Evidence, error) { return nil, damaged })
	if err != nil || !withhold || account != "carol" {
		t.Errorf("range with unreadable roots: account %q, withhold %v, %v; want withheld for carol", account, withhold, err)
	}
}

// Roots past the limit are dropped as they merge, and a dropped root may
// have been local evidence, so an address or service block whose root set
// is full is never withheld. One root short of full it still is. A range
// is withheld whatever its roots.
func TestCustomerWithholdFullRootSet(t *testing.T) {
	intel := func() ([]Evidence, error) { return []Evidence{{rec: evidenceRecord{Basis: BasisIntel}}}, nil }
	hit := func(Target) (string, bool) { return "carol", true }
	targets := map[Kind]Target{
		KindBlockIP:      mustAddr(t, "192.0.2.30"),
		KindBlockService: mustService(t, "192.0.2.30", "tcp", 22),
		KindBlockSubnet:  mustPrefix(t, "198.51.100.0/24"),
	}
	for kind, target := range targets {
		for _, n := range []int{MaxRoots - 1, MaxRoots} {
			c := Candidate{Key: CandidateKey{Kind: kind, Target: target}, Roots: make([]EvidenceID, n)}
			account, withhold, err := CustomerWithhold(c, hit, intel)
			want := kind == KindBlockSubnet || n < MaxRoots
			if err != nil || withhold != want || (want && account != "carol") || (!want && account != "") {
				t.Errorf("%s with %d roots: account %q, withhold %v, %v; want withhold %v", kind, n, account, withhold, err, want)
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

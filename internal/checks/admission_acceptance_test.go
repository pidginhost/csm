package checks

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
)

// acceptanceProducers registers a producer for each attribution kind the
// acceptance tables cover, publishing the checks that accept it.
// Classification comes from the check, not the producer, so one producer
// stands in for each.
type acceptanceProducers map[string]*admission.Producer

func acceptanceProducer(t *testing.T) acceptanceProducers {
	t.Helper()
	reg, err := admission.NewRegistry(checkpolicy.AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[admission.Attribution][]string{}
	for _, check := range []string{"email_cloud_relay_abuse", "email_compromised_account", "ssh_login_unknown_ip", "c2_connection", "mail_account_compromised"} {
		byKind[rowKind(check)] = append(byKind[rowKind(check)], check)
	}
	out := acceptanceProducers{}
	for kind, checks := range byKind {
		p, err := reg.Register(admission.ProducerSpec{
			ID: admission.ProducerID("acceptance_" + kind.String()), Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
			Checks: checks, Attribution: admission.Attributions(kind),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range checks {
			out[check] = p
		}
	}
	return out
}

// rowKind is the first attribution kind check's registry row accepts.
func rowKind(check string) admission.Attribution {
	row := checkpolicy.ResponsePolicyFor(check).Attribution
	for k := admission.AttributionPeer; k.Valid(); k++ {
		if row.Has(k) {
			return k
		}
	}
	return admission.AttributionUnknown
}

func acceptanceMint(p acceptanceProducers, check string, sev admission.Severity, cursor string, observed time.Time) (admission.Evidence, admission.Target, error) {
	return acceptanceMintFor(p, check, sev, "192.0.2.10", cursor, observed)
}

func acceptanceMintFor(p acceptanceProducers, check string, sev admission.Severity, address, cursor string, observed time.Time) (admission.Evidence, admission.Target, error) {
	target, err := admission.CanonicalAddress(address, admission.Caps{})
	if err != nil {
		return admission.Evidence{}, target, err
	}
	e, err := p[check].Mint(admission.EvidenceInput{
		Check: check, FindingID: "0123456789abcdef", Severity: sev, Attribution: rowKind(check),
		Observation: admission.ObservationRef{Stream: "fixture", Cursor: cursor, Version: 1},
		ObservedAt:  observed, Parser: admission.ParserRef{Name: "fixture", Version: 1}, Target: target,
	})
	return e, target, err
}

// The mail heuristics and an ordinary successful SSH login are local C2
// evidence at High and Critical, also with a second observation of the check;
// only a C2 connection and a Critical mail compromise are direct C3.
func TestAdmissionAcceptanceClassifiesProductionChecks(t *testing.T) {
	p := acceptanceProducer(t)
	observed := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		check string
		sev   admission.Severity
		class admission.Class
		c3    bool
	}{
		{"email_cloud_relay_abuse", admission.SeverityHigh, admission.ClassC2, false},
		{"email_cloud_relay_abuse", admission.SeverityCritical, admission.ClassC2, false},
		{"email_compromised_account", admission.SeverityHigh, admission.ClassC2, false},
		{"email_compromised_account", admission.SeverityCritical, admission.ClassC2, false},
		{"ssh_login_unknown_ip", admission.SeverityHigh, admission.ClassC2, false},
		{"ssh_login_unknown_ip", admission.SeverityCritical, admission.ClassC2, false},
		{"c2_connection", admission.SeverityHigh, admission.ClassC3, true},
		{"c2_connection", admission.SeverityCritical, admission.ClassC3, true},
		{"mail_account_compromised", admission.SeverityCritical, admission.ClassC3, true},
	} {
		t.Run(fmt.Sprintf("%s/%s", c.check, c.sev), func(t *testing.T) {
			first, target, err := acceptanceMint(p, c.check, c.sev, "1", observed)
			if err != nil {
				t.Fatal(err)
			}
			again, _, err := acceptanceMint(p, c.check, c.sev, "2", observed.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if first.ID() == again.ID() {
				t.Fatal("distinct observations minted the same evidence ID")
			}
			for _, roots := range [][]admission.Evidence{{first}, {first, again}} {
				a, err := admission.Assess(target, roots, observed.Add(time.Minute))
				if err != nil {
					t.Fatal(err)
				}
				if a.Tier.Class != c.class || a.Tier.Severity != c.sev || a.DirectC3 != c.c3 || a.Corroborated || a.Reserved() != c.c3 || len(a.Roots) != len(roots) {
					t.Fatalf("%d observations: assessment %+v, want class %s severity %s direct %v and no corroboration", len(roots), a, c.class, c.sev, c.c3)
				}
			}
		})
	}
}

// A mail compromise from an established multi-mailbox source is High, and
// High is below that check's floor: it never becomes evidence.
func TestAdmissionAcceptanceRefusesHighMailCompromise(t *testing.T) {
	p := acceptanceProducer(t)
	_, _, err := acceptanceMint(p, "mail_account_compromised", admission.SeverityHigh, "1", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC))
	if reason, ok := admission.ReasonOf(err); !ok || reason != admission.ReasonPolicy {
		t.Fatalf("mint error %v, want a policy refusal", err)
	}
}

// An established connection to a listed C2 address names that destination
// and is direct C3 evidence.
func TestAdmissionAcceptanceC2ConnectionProducer(t *testing.T) {
	data := procTCPHeader + tcpLine("0", hexAddr(192, 0, 2, 100, 54321), hexAddr(203, 0, 113, 9, 443), "01")
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		if path == "/proc/sys/kernel/random/boot_id" {
			return []byte("4b5f6e0c-1d2e-4f3a-9b8c-7d6e5f4a3b2c\n"), nil
		}
		return []byte(data), nil
	}})
	findings := CheckOutboundConnections(context.Background(), &config.Config{C2Blocklist: []string{"203.0.113.9"}, BackdoorPorts: []int{}}, nil)
	var c2 []alert.Finding
	for _, f := range findings {
		if f.Check == "c2_connection" {
			c2 = append(c2, f)
		}
	}
	if len(c2) != 1 || c2[0].Severity != alert.Critical || c2[0].SourceIP != "203.0.113.9" {
		t.Fatalf("c2 findings %+v, want one Critical naming the destination", c2)
	}
	// The scanner's own stamp, not a fixture observation, is minted.
	producer, in, err := AdmissionEvidence(c2[0])
	if err != nil || producer != checkpolicy.ProducerConnectionScan || in.Attribution != admission.AttributionSocketDestination || in.Observation.Cursor != "12345" {
		t.Fatalf("AdmissionEvidence = %q, %+v, %v; want the connection scan's socket", producer, in, err)
	}
	reg, err := admission.NewRegistry(checkpolicy.AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	var row checkpolicy.ProducerEntry
	for _, entry := range checkpolicy.ProducerTable() {
		if entry.Spec.ID == checkpolicy.ProducerConnectionScan {
			row = entry
		}
	}
	p, err := reg.Register(row.Spec)
	if err != nil {
		t.Fatal(err)
	}
	e, err := p.Mint(in)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := admission.Assess(in.Target, []admission.Evidence{e}, e.ObservedAt()); err != nil || !a.DirectC3 {
		t.Fatalf("assessment %+v err %v, want direct C3", a, err)
	}
}

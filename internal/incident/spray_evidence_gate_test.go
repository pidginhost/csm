package incident

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// A credential-spray incident blocks only an address that a finding with
// address evidence attests, like every other incident block. Raw mailbox
// failures (the default per-check list) are visibility, not evidence.
func TestSprayBlockNeedsAnAttestedAddress(t *testing.T) {
	for _, c := range []struct {
		name, check string
		want        int
	}{
		{"failures without evidence", "email_auth_failure_realtime", 0},
		{"address evidence", "pam_bruteforce", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var cap blockCapture
			corr := NewCorrelator(CorrelatorConfig{
				OpenThreshold: 1,
				SpraySuppression: SpraySuppressionConfig{
					Enabled:            true,
					DistinctMailboxes:  2,
					SeverityEscalateAt: 2,
					PerCheck:           map[string]bool{c.check: true},
					BlockAtSeverity:    "high",
				},
				OnSprayBlock:    cap.record,
				AddressEvidence: func(check string, _ alert.Severity) bool { return check == "pam_bruteforce" },
			})
			now := time.Unix(1_700_000_000, 0)
			corr.now = func() time.Time { return now }
			corr.spray.now = corr.now
			for i := 0; i < 3; i++ {
				f := alert.Finding{Check: c.check, Severity: alert.High, SourceIP: "192.0.2.76",
					Mailbox: fmt.Sprintf("user%d@example.com", i), Message: "failure", Timestamp: now}
				if _, _, err := corr.OnFinding(f); err != nil {
					t.Fatal(err)
				}
				now = now.Add(time.Second)
			}
			if got := cap.len(); got != c.want {
				t.Fatalf("spray blocks %d, want %d", got, c.want)
			}
		})
	}
}

func TestRestoredSprayWaitsForItsOwnAttestation(t *testing.T) {
	const attesting = "modsec_csm_block_escalation"
	const advisory = "wp_login_bruteforce"
	now := time.Unix(1_700_000_000, 0)
	cfg := CorrelatorConfig{
		Now:             func() time.Time { return now },
		AddressEvidence: func(check string, _ alert.Severity) bool { return check == attesting },
		Root:            testRoots(t),
		SpraySuppression: SpraySuppressionConfig{
			Enabled: true, DistinctMailboxes: 1, BlockAtSeverity: "high",
			PerCheck: map[string]bool{attesting: true, advisory: true},
		},
	}
	first := NewCorrelator(cfg)
	id := feed(t, first, &now, attestingFinding(attesting, alert.High, 1))
	snapshot := first.Snapshot()
	if len(snapshot) != 1 || snapshot[0].Kind != KindCredentialSpray {
		t.Fatal("expected one open spray incident")
	}

	fresh := attestingFinding(attesting, alert.High, 3)
	refusal := &admission.Error{Reason: admission.ReasonAttribution, Cause: admission.CauseUnreachable}
	cfg.Root = func(f alert.Finding) PreparedRoot { return PreparedRoot{Finding: f, Err: refusal} }
	var requests []string
	var last PreparedRoot
	cfg.OnSprayBlock = func(_, _ string, _ time.Duration, findingID string, root PreparedRoot) BlockAnswer {
		requests = append(requests, findingID)
		last = root
		return BlockLive
	}
	second := NewCorrelator(cfg)
	second.Restore(snapshot)
	if got := feed(t, second, &now, attestingFinding(advisory, alert.High, 2)); got != id {
		t.Fatalf("advisory joined %q, want restored spray %q", got, id)
	}
	inc, _ := second.Get(id)
	if len(requests) != 0 || inc.AutoBlock.Count != 0 || len(second.pendingSprayBlocks) != 0 || len(second.pendingIncidentBlocks) != 0 {
		t.Fatalf("restored spray requested or latched a block: requests=%v state=%+v", requests, inc.AutoBlock)
	}
	feed(t, second, &now, fresh)
	fresh.Timestamp = now
	inc, _ = second.Get(id)
	if len(requests) != 1 || requests[0] != alert.FindingID(fresh) || last.Err != refusal || inc.AutoBlock.Count != 1 {
		t.Fatalf("fresh spray request=%v refusal=%v state=%+v", requests, last.Err, inc.AutoBlock)
	}
}

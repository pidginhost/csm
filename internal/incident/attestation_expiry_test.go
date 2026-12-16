package incident

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

func TestExpiredAttestationCannotLatchBlock(t *testing.T) {
	for _, spray := range []bool{false, true} {
		for _, mint := range []string{"minted", "refused", "no minter"} {
			t.Run(fmt.Sprintf("spray=%t/%s", spray, mint), func(t *testing.T) {
				now := time.Unix(1_700_000_000, 0)
				roots := testRoots(t)
				calls := 0
				block := func(_, _ string, _ time.Duration, _ string, _ PreparedRoot) BlockAnswer { calls++; return BlockLive }
				const check = "modsec_csm_block_escalation"
				cfg := CorrelatorConfig{
					OpenThreshold: 1, AddressEvidence: func(name string, _ alert.Severity) bool { return name == check },
					Root: func(f alert.Finding) PreparedRoot {
						if mint == "refused" {
							return PreparedRoot{Err: &admission.Error{Reason: admission.ReasonInvalid}}
						}
						f.Timestamp = f.Observation.ObservedAt
						return roots(f)
					},
				}
				if mint == "no minter" {
					cfg.Root = nil
				}
				if spray {
					cfg.SpraySuppression = SpraySuppressionConfig{Enabled: true, DistinctMailboxes: 2, SeverityEscalateAt: 2, PerCheck: map[string]bool{check: true}, BlockAtSeverity: "high"}
					cfg.OnSprayBlock = block
				} else {
					cfg.AutoBlock = IncidentAutoBlockConfig{Enabled: true, BlockAtSeverity: "critical"}
					cfg.OnIncidentBlock = block
				}
				c := NewCorrelator(cfg)
				c.now = func() time.Time { return now }
				emit := func(i int, age time.Duration) string {
					t.Helper()
					f := attestingFinding(check, alert.Critical, i)
					if spray {
						f.Mailbox = fmt.Sprintf("user%d@example.com", i)
					}
					f.Observation.ObservedAt = now.Add(-age)
					return feed(t, c, &now, f)
				}
				emit(1, admission.RootFreshness)
				id := emit(2, admission.RootFreshness)
				if inc, ok := c.Get(id); !ok || calls != 0 || inc.AutoBlock.Count != 0 || len(c.pendingIncidentBlocks)+len(c.pendingSprayBlocks) != 0 {
					t.Fatalf("expired attestation made %d calls", calls)
				}
				if got := emit(3, 0); got != id || calls != 1 {
					t.Fatalf("fresh attestation on %s (want %s) made %d calls", got, id, calls)
				}
			})
		}
	}
}

func TestAttestationExpiresDuringIncidentPersist(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	calls := 0
	c := NewCorrelator(CorrelatorConfig{
		OpenThreshold: 1, AddressEvidence: attestEveryCheck, Root: testRoots(t),
		AutoBlock:       IncidentAutoBlockConfig{Enabled: true, BlockAtSeverity: "critical"},
		Persist:         func(Incident) error { now = now.Add(time.Second); return nil },
		OnIncidentBlock: func(_, _ string, _ time.Duration, _ string, _ PreparedRoot) BlockAnswer { calls++; return BlockLive },
	})
	c.now = func() time.Time { return now }
	f := attestingFinding("modsec_csm_block_escalation", alert.Critical, 1)
	f.Timestamp = now.Add(time.Second - admission.RootFreshness)
	id, _, err := c.OnFinding(f)
	if err != nil {
		t.Fatal(err)
	}
	if inc, ok := c.Get(id); !ok || calls != 0 || inc.AutoBlock.Count != 0 {
		t.Fatalf("expired during persistence, made %d calls", calls)
	}
}

func TestOldAttestationWithoutMinterAfterTrimOrRestore(t *testing.T) {
	for _, mode := range []string{"trim", "restore", "restore trimmed", "disk", "disk trimmed"} {
		t.Run(mode, func(t *testing.T) {
			var ids []string
			c, now := attestingCorrelator(t, &ids)
			trim := mode != "restore" && mode != "disk"
			if trim {
				for i := range maxIncidentTimeline / 2 {
					feed(t, c, now, attestingFinding("wp_login_bruteforce", alert.High, i))
				}
			}
			evidence := attestingFinding("modsec_csm_block_escalation", alert.High, 0)
			evidence.Timestamp = now.Add(-admission.RootFreshness)
			id, _, err := c.OnFinding(evidence)
			if err != nil {
				t.Fatal(err)
			}
			if trim {
				for i := maxIncidentTimeline; i < 2*maxIncidentTimeline; i++ {
					feed(t, c, now, attestingFinding("wp_login_bruteforce", alert.High, i))
				}
				inc, _ := c.Get(id)
				for _, ev := range inc.Timeline {
					if ev.FindingID == alert.FindingID(evidence) {
						t.Fatal("attesting finding was not trimmed")
					}
				}
			}
			if mode != "trim" {
				stored, _ := c.Get(id)
				if mode == "disk" || mode == "disk trimmed" {
					stored.CreatedAt = evidence.Timestamp.Add(-time.Hour)
					raw, err := json.Marshal(stored)
					if err != nil {
						t.Fatal(err)
					}
					stored = Incident{}
					if err := json.Unmarshal(raw, &stored); err != nil {
						t.Fatal(err)
					}
				}
				c.Restore([]Incident{stored})
			}
			got := feed(t, c, now, attestingFinding("wp_login_bruteforce", alert.Critical, 9999))
			if inc, ok := c.Get(id); !ok || got != id || len(ids) != 0 || inc.AutoBlock.Count != 0 {
				t.Fatalf("incident %s (want %s) requested %v", got, id, ids)
			}
		})
	}
}

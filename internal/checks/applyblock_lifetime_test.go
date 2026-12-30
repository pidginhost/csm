package checks

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/platform"
)

// A derived block that asks to last longer than block_expiry keeps its
// legacy block while admission executes: admission would cut it to
// block_expiry, so it only previews the block. A block that fits is taken.
func TestApplyBlockKeepsLongerDerivedBlocksLegacy(t *testing.T) {
	const week = 7 * 24 * time.Hour
	for _, tc := range []struct {
		name     string
		executes bool
		ttl      time.Duration
		handed   int
		legacy   bool
	}{
		{"executing, longer", true, week, 1, true},
		{"previewing, longer", false, week, 1, true},
		{"executing, at block expiry", true, time.Hour, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
			blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
			applyBlockTestSetup(t, blocker)
			a := withAdmission(t)
			a.executes = tc.executes
			_, err := ApplyBlock(cfg, ApplyBlockRequest{
				IP: "203.0.113.91", EngineReason: "CSM incident block", Reason: "incident rung 2",
				TTL: tc.ttl, Source: BlockSourceIncident, Entry: admission.EntryIncident,
				Check: "wp_login_bruteforce", RootFinding: alert.Finding{Check: "wp_login_bruteforce"},
			})
			if got := len(a.responses()); got != tc.handed {
				t.Fatalf("admission handed %d blocks, want %d", got, tc.handed)
			}
			if !tc.legacy {
				if !errors.Is(err, ErrBlockTakenByAdmission) || len(blocker.calls) != 0 {
					t.Fatalf("ApplyBlock = %v, engine calls %+v; want the block left to admission", err, blocker.calls)
				}
				return
			}
			if err != nil || len(blocker.calls) != 1 || blocker.calls[0].timeout != tc.ttl {
				t.Fatalf("ApplyBlock = %v, engine calls %+v; want the legacy block for %s", err, blocker.calls, tc.ttl)
			}
		})
	}
}

// A policy publication during the hand-off cannot take a longer block
// legacy kept for the previewing owner: the hand-off reads execution once.
func TestApplyBlockLongerBlockUsesOneAdmissionSnapshot(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)
	preview := withAdmission(t)
	SetResponseAdmission(scanSwitchAdmission{preview, func() {
		preview.mu.Lock()
		preview.executes = true
		preview.mu.Unlock()
	}})
	const week = 7 * 24 * time.Hour
	_, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.92", EngineReason: "CSM incident block", Reason: "incident rung 2",
		TTL: week, Source: BlockSourceIncident, Entry: admission.EntryIncident,
		Check: "wp_login_bruteforce", RootFinding: alert.Finding{Check: "wp_login_bruteforce"},
	})
	if err != nil || len(blocker.calls) != 1 || blocker.calls[0].timeout != week {
		t.Fatalf("ApplyBlock = %v, engine calls %+v; want the legacy block", err, blocker.calls)
	}
}

// A longer derived block whose root admission refused as a CDN
// edge or a proxied client is blocked by neither path, as one that fits is,
// and the refusal is counted once. Incident escalation reaches both
// lifetimes: a week on the second block, 30 days from the third.
func TestApplyBlockLongerBlockOfAnUncontainedRootIsNotBlocked(t *testing.T) {
	for _, ttl := range []time.Duration{7 * 24 * time.Hour, admission.LongLifetime} {
		for _, cause := range []admission.Cause{admission.CauseProxyPeer, admission.CauseUnreachable} {
			t.Run(ttl.String()+"/"+cause.String(), func(t *testing.T) {
				cfg := pendingTestConfig(t)
				blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
				applyBlockTestSetup(t, blocker)
				a := withAdmission(t)
				a.executes = true
				_, err := ApplyBlock(cfg, ApplyBlockRequest{
					IP: "203.0.113.93", EngineReason: "CSM incident block", Reason: "incident escalation",
					TTL: ttl, Source: BlockSourceIncident, Entry: admission.EntryIncident,
					Check: "wp_login_bruteforce", RootFinding: alert.Finding{Check: "wp_login_bruteforce"}, RootErr: attributionRefusal(cause),
				})
				if !errors.Is(err, ErrBlockTakenByAdmission) || len(blocker.calls) != 0 {
					t.Fatalf("ApplyBlock = %v, engine calls %+v; want no block", err, blocker.calls)
				}
				if len(a.refused) != 1 {
					t.Fatalf("refusals counted = %v, want one", a.refused)
				}
			})
		}
	}
}

// block_expiry parses as the scan loop reads it: an empty, unparsable or
// nonpositive value falls back to 24 hours. With admission's lease set to
// that value, only a block asked to outlast it stays legacy while admission
// executes, and the legacy block keeps the asked lifetime.
func TestApplyBlockLeaseParsingBoundary(t *testing.T) {
	for _, tc := range []struct {
		setting string
		lease   time.Duration
	}{{"", 24 * time.Hour}, {"invalid", 24 * time.Hour}, {"1h", time.Hour}, {"0s", 24 * time.Hour}, {"-1h", 24 * time.Hour}} {
		if got := parseExpiry(tc.setting); got != tc.lease {
			t.Fatalf("lease of %q = %s, want %s", tc.setting, got, tc.lease)
		}
	}
	for _, tc := range []struct {
		setting string
		lease   time.Duration
	}{{"", 24 * time.Hour}, {"invalid", 24 * time.Hour}, {"1h", time.Hour}} {
		type run struct {
			name     string
			ttl      time.Duration
			executes bool
			rootErr  error
			legacy   bool
		}
		runs := []run{
			{"below", tc.lease / 2, true, nil, false},
			{"equal", tc.lease, true, nil, false},
			{"above", 2 * tc.lease, true, nil, true},
			{"above, previewing", 2 * tc.lease, false, nil, true},
			{"above, proxy edge root", 2 * tc.lease, true, attributionRefusal(admission.CauseProxyPeer), false},
			{"above, proxied client root", 2 * tc.lease, true, attributionRefusal(admission.CauseUnreachable), false},
		}
		for _, r := range runs {
			t.Run(tc.setting+"/"+r.name, func(t *testing.T) {
				cfg := pendingTestConfig(t)
				cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
				cfg.AutoResponse.BlockExpiry = tc.setting
				blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
				applyBlockTestSetup(t, blocker)
				a := withAdmission(t)
				// The owner's lease is read from the same setting.
				a.executes, a.lease = r.executes, tc.lease
				_, err := ApplyBlock(cfg, ApplyBlockRequest{
					IP: "203.0.113.89", EngineReason: "CSM incident block", Reason: "incident block",
					TTL: r.ttl, Source: BlockSourceIncident, Entry: admission.EntryIncident,
					Check: "wp_login_bruteforce", RootFinding: alert.Finding{Check: "wp_login_bruteforce"}, RootErr: r.rootErr,
				})
				if r.legacy {
					if err != nil || len(blocker.calls) != 1 || blocker.calls[0].timeout != r.ttl {
						t.Fatalf("ApplyBlock = %v, engine calls %+v; want the legacy block for %s", err, blocker.calls, r.ttl)
					}
					return
				}
				if !errors.Is(err, ErrBlockTakenByAdmission) || len(blocker.calls) != 0 {
					t.Fatalf("ApplyBlock = %v, engine calls %+v; want the block left to admission", err, blocker.calls)
				}
			})
		}
	}
}

// A derived request can outlive the proxy inventory used to mint its root.
func TestLegacyLifetimeRechecksProxyPeer(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	for _, ttl := range []time.Duration{time.Hour, 7 * 24 * time.Hour, admission.LongLifetime} {
		for _, tc := range []struct {
			name                 string
			sessionPeer, preview bool
		}{
			{name: "web peer"},
			{name: "SSH peer", sessionPeer: true},
			{name: "preview", preview: true},
		} {
			t.Run(ttl.String()+"/"+tc.name, func(t *testing.T) {
				cfg := pendingTestConfig(t)
				cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
				blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
				applyBlockTestSetup(t, blocker)
				a := withAdmission(t)
				a.executes = !tc.preview
				if ttl == time.Hour {
					a.respondErr = &admission.Error{Reason: admission.ReasonEngineUnavailable}
				}
				f := httpPeerFinding("203.0.113.91")
				if tc.sessionPeer {
					f.Check, f.Attribution = "ssh_login_unknown_ip", admission.AttributionPeer
					f.Observation.Producer = string(checkpolicy.ProducerSSHJournal)
				}
				withKnownProxyPrefixes(t)
				root := realRoot(t, f)
				withKnownProxyPrefixes(t, "203.0.113.0/24")
				_, err := ApplyBlock(cfg, ApplyBlockRequest{IP: f.SourceIP, TTL: ttl, Root: root, Source: BlockSourceIncident, Entry: admission.EntryIncident})
				if tc.sessionPeer || tc.preview {
					if err != nil || len(blocker.calls) != 1 || blocker.calls[0].timeout != ttl || len(a.refused) != 0 {
						t.Fatalf("legacy block: err=%v calls=%+v refusals=%v", err, blocker.calls, a.refused)
					}
				} else if !errors.Is(err, ErrBlockTakenByAdmission) || len(blocker.calls) != 0 || len(a.refused) != 1 || a.refused[0] != f.Check || len(a.responses()) != 0 {
					t.Fatalf("err=%v calls=%+v refusals=%v submissions=%d", err, blocker.calls, a.refused, len(a.responses()))
				}
			})
		}
	}
}

// A rewrite can mask the unreachable cause at mint time. The parser still
// recorded that this client was forwarded through a trusted proxy.
func TestIncidentBlockOfForwardedClient(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive, Server: platform.WSApache})
	f := httpPeerFinding("203.0.113.91")
	f.Attribution = admission.AttributionTrustedHTTPChain
	_, _, rootErr := AdmissionEvidence(f)
	if admission.CauseOf(rootErr) != admission.CauseRewrittenLog || forgeableRewrite(rootErr) {
		t.Fatalf("expected the Apache header rewrite exception, got %v", rootErr)
	}
	for _, ttl := range []time.Duration{time.Hour, 7 * 24 * time.Hour, admission.LongLifetime} {
		t.Run(ttl.String(), func(t *testing.T) {
			cfg := pendingTestConfig(t)
			blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
			applyBlockTestSetup(t, blocker)
			a := withAdmission(t)
			a.executes = true
			_, err := ApplyBlock(cfg, ApplyBlockRequest{IP: f.SourceIP, TTL: ttl, RootFinding: f, RootErr: rootErr, Entry: admission.EntryIncident, Source: BlockSourceIncident})
			if !errors.Is(err, ErrBlockTakenByAdmission) || len(blocker.calls) != 0 || len(a.responses()) != 0 || len(a.refused) != 1 {
				t.Fatalf("err=%v calls=%+v refusals=%v submissions=%d", err, blocker.calls, a.refused, len(a.responses()))
			}
		})
	}
}

// While admission is live, a derived block left to legacy still has to pass
// its entry's switches: a disabled entry gets no legacy block, and a block
// legacy would have applied is not previewed either.
func TestDisabledIncidentCannotFallBackToLegacy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ttl    time.Duration
		answer error
		handed int
	}{
		{"long", 7 * 24 * time.Hour, nil, 0},
		{"permanent", 0, nil, 0},
		{"closed ingress", time.Hour, &admission.Error{Reason: admission.ReasonEngineUnavailable}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.Incidents.AutoBlock.Enabled = false
			blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
			applyBlockTestSetup(t, blocker)
			a := withAdmission(t)
			a.executes, a.respondErr = true, tc.answer
			_, err := ApplyBlock(cfg, ApplyBlockRequest{
				IP: "192.0.2.48", Source: BlockSourceIncident, Entry: admission.EntryIncident,
				TTL: tc.ttl, Check: "wp_login_bruteforce",
			})
			if !errors.Is(err, ErrAutoBlockDisabled) || len(blocker.calls) != 0 {
				t.Fatalf("disabled entry fallback = %v, calls %+v", err, blocker.calls)
			}
			if got := len(a.responses()); got != tc.handed {
				t.Fatalf("admission handed %d blocks, want %d: %+v", got, tc.handed, a.responses())
			}
		})
	}
}

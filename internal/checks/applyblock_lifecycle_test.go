package checks

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// recordingRequestBlocker records the request the engine would act on,
// whichever entry point a block arrives through.
type recordingRequestBlocker struct {
	outcomeStubBlocker
	requests      []firewall.ActionRequest
	ordinaryCalls int
	fail          error
	apply         func(firewall.ActionRequest) (firewall.BlockOutcome, error)
}

func (b *recordingRequestBlocker) BlockIPRequest(req firewall.ActionRequest) (firewall.BlockOutcome, error) {
	b.requests = append(b.requests, req)
	switch {
	case b.apply != nil:
		return b.apply(req)
	case b.fail != nil:
		return firewall.BlockOutcomeNoop, b.fail
	}
	return firewall.BlockOutcomeLive, nil
}

// BlockIPOutcomeWithFindingID fills the request as the real engine does.
func (b *recordingRequestBlocker) BlockIPOutcomeWithFindingID(ip, reason string, ttl time.Duration, id string) (firewall.BlockOutcome, error) {
	b.ordinaryCalls++
	return b.BlockIPRequest(firewall.ActionRequest{Operation: "block", Target: ip, Reason: reason, TTL: ttl, FindingID: id, Automatic: true, Actor: "daemon"})
}

func TestApplyBlockKeepsCauseForEverySource(t *testing.T) {
	setAutoBlockNow(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	for _, source := range []string{BlockSourceScan, BlockSourceChallenge, BlockSourceIncident, BlockSourceCentral} {
		t.Run(source, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			blocker := &recordingRequestBlocker{}
			applyBlockTestSetup(t, blocker)
			res, err := ApplyBlock(cfg, ApplyBlockRequest{FindingID: "finding-origin", IP: "203.0.113.70", EngineReason: "CSM auto-block: observed abuse", Reason: "observed abuse", TTL: time.Hour, Source: source})
			if err != nil || res.Outcome != firewall.BlockOutcomeLive || len(res.Findings) != 1 {
				t.Fatalf("result=%+v err=%v", res, err)
			}
			want := firewall.ActionRequest{Operation: "block", Target: "203.0.113.70", Reason: "CSM auto-block: observed abuse", FindingID: "finding-origin", TTL: time.Hour, Actor: "daemon", Automatic: true}
			if blocker.ordinaryCalls != 1 || len(blocker.requests) != 1 || blocker.requests[0] != want {
				t.Fatalf("ordinary calls=%d, requests=%+v, want one ordinary call with %+v", blocker.ordinaryCalls, blocker.requests, want)
			}
			tracked := loadBlockState(cfg.StatePath)
			if len(tracked.IPs) != 1 || tracked.IPs[0].FindingID != "finding-origin" {
				t.Fatalf("tracker lost the cause: %+v", tracked.IPs)
			}
		})
	}
}

func TestApplyBlockFailuresDoNotRecordSuccess(t *testing.T) {
	for _, failure := range []error{firewall.ErrStateCommitUncertain, firewall.ErrActionUnknown, errors.New("engine unavailable")} {
		t.Run(failure.Error(), func(t *testing.T) {
			cfg := pendingTestConfig(t)
			blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive, err: failure}
			applyBlockTestSetup(t, blocker)
			res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: "203.0.113.71", Source: BlockSourceScan, TTL: time.Hour})
			if !errors.Is(err, failure) || len(res.Findings) != 0 {
				t.Fatalf("failed admission reported success: %+v %v", res, err)
			}
			if len(blocker.calls) != 1 {
				t.Fatalf("block calls = %+v, want one", blocker.calls)
			}
			if _, found := GetThreatDB().Lookup("203.0.113.71"); found {
				t.Fatal("uncertain action wrote a successful threat row")
			}
			if state := loadBlockState(cfg.StatePath); len(state.IPs) != 0 {
				t.Fatalf("uncertain action wrote tracker success: %+v", state.IPs)
			}
		})
	}
}

func TestApplyBlockVerifiedAuditFailureKeepsBookkeeping(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outcome  firewall.BlockOutcome
		wantLive bool
	}{
		{name: "live", outcome: firewall.BlockOutcomeLive, wantLive: true},
		{name: "no change", outcome: firewall.BlockOutcomeNoop},
		{name: "dry run", outcome: firewall.BlockOutcomeDryRun},
		{name: "allowed", outcome: firewall.BlockOutcomeAllowed},
		{name: "allowlisted", outcome: firewall.BlockOutcomeAllowlisted},
		{name: "unknown", outcome: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.AutoResponse.PermBlock = true
			deliveryErr := errors.New("audit sink unavailable")
			blocker := &outcomeStubBlocker{outcome: tc.outcome, err: errors.Join(firewall.ErrActionAuditPending, deliveryErr)}
			applyBlockTestSetup(t, blocker)
			res, err := ApplyBlock(cfg, ApplyBlockRequest{FindingID: "finding-linked", IP: "203.0.113.73", EngineReason: "CSM auto-block: observed abuse", Reason: "observed abuse", Source: BlockSourceScan, TTL: time.Hour})
			if res.Outcome != tc.outcome || !errors.Is(err, firewall.ErrActionAuditPending) || !errors.Is(err, deliveryErr) {
				t.Fatalf("got %q, %v, want %q and both audit errors", res.Outcome, err, tc.outcome)
			}
			_, threatFound := GetThreatDB().Lookup("203.0.113.73")
			state := loadBlockState(cfg.StatePath)
			escalation := loadPermBlockTracker(cfg.StatePath)
			wantRows := 0
			if tc.wantLive {
				wantRows = 1
			}
			if threatFound != tc.wantLive || len(state.IPs) != wantRows || len(res.Findings) != wantRows || len(escalation.IPs["203.0.113.73"]) != wantRows {
				t.Fatalf("wrong verified bookkeeping: threat=%t tracker=%+v findings=%+v escalation=%+v", threatFound, state.IPs, res.Findings, escalation)
			}
			if tc.wantLive && (state.IPs[0].FindingID != "finding-linked" || state.IPs[0].ExpiresAt.Sub(state.IPs[0].BlockedAt) < 59*time.Minute) {
				t.Fatalf("verified block lost cause or expiry: %+v", state.IPs[0])
			}
		})
	}
}

func TestApplyBlockLateAuditDoesNotClaimCentralBlock(t *testing.T) {
	cfg, b := claimSetup(t)
	const ip = "203.0.113.74"
	centralBlockOf(t, cfg, ip)
	swapBlocker(t, retryOutcomeBlocker{
		retryQueueBlocker: retryQueueBlocker{contains: b.IsBlocked},
		outcome:           firewall.BlockOutcomeNoop,
		err:               errLateAudit,
	})
	res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: ip, Source: BlockSourceIncident, TTL: time.Hour})
	if !errors.Is(err, errLateAudit) || res.Outcome != firewall.BlockOutcomeNoop || len(res.Findings) != 0 {
		t.Fatalf("late audit over a central block = %+v, %v", res, err)
	}
	if c, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || c.Local != nil {
		t.Errorf("no-op changed central ownership: %+v, found %t", c, ok)
	}
	if strikes := loadPermBlockTracker(cfg.StatePath).IPs[ip]; len(strikes) != 0 {
		t.Errorf("no-op earned local strikes: %v", strikes)
	}
}

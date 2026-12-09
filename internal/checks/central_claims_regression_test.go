package checks

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

func loadPermBlockTracker(path string) *permBlockTracker {
	tracker, _ := readPermBlockTracker(path)
	return tracker
}

func savePermBlockTracker(path string, tracker *permBlockTracker) {
	if err := writePermBlockTracker(path, tracker); err != nil {
		panic(err)
	}
}

func TestCentralClaimPendingAndFinding(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		refuse, same, challenge, wantLocal bool
	}{
		{name: "accepted", same: true, wantLocal: true},
		{name: "refused", refuse: true, same: true},
		{name: "independent pending", refuse: true, wantLocal: true},
		{name: "challenge", same: true, challenge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := claimSetup(t)
			const ip = "203.0.113.80"
			centralBlockOf(t, cfg, ip)
			f := wafFinding(ip)
			if tc.challenge {
				cfg.Challenge.Enabled = true
				withChallengeList(t, &mockIPList{ips: map[string]bool{}})
				f.Check = "wp_login_bruteforce"
			}
			p := pendingIP{IP: ip, Check: f.Check, Severity: f.Severity, FindingID: alert.FindingID(f)}
			if !tc.same {
				p.FindingID = "independent"
			}
			state := loadBlockState(cfg.StatePath)
			state.Pending = []pendingIP{p}
			saveBlockState(cfg.StatePath, state)
			a := withAdmission(t)
			a.executes = true
			if tc.refuse {
				a.respondErr = &admission.Error{Reason: admission.ReasonInvalid}
			}
			ChallengeThenBlock(cfg, []alert.Finding{f})
			if n := len(loadBlockState(cfg.StatePath).Pending); n != 0 {
				t.Fatalf("pending = %d, want 0", n)
			}
			if tc.wantLocal {
				wantLocal(t, cfg, ip, 1)
			} else if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || len(loadPermBlockTracker(cfg.StatePath).IPs[ip]) != 0 {
				t.Fatal("a refused or challenged finding earned a strike")
			}
		})
	}
}

func TestCentralClaimAdmittedState(t *testing.T) {
	for _, mode := range []string{"read error", "block ended", "ledger owned", "dry run"} {
		t.Run(mode, func(t *testing.T) {
			cfg, b := claimSetup(t)
			const ip = "203.0.113.81"
			centralBlockOf(t, cfg, ip)
			originalFS := osFS
			switch mode {
			case "read error":
				t.Cleanup(func() { osFS = originalFS })
				osFS = &retryQueueReadFailure{OS: realOS{}, path: filepath.Join(cfg.StatePath, blockStateFile), calls: 1, fail: true}
			case "block ended":
				delete(b.live, ip)
			case "ledger owned":
				claims := loadCentralBlocks(cfg.StatePath)
				c := claims.IPs[ip]
				c.Admission = true
				claims.put(ip, c)
				if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
					t.Fatal(err)
				}
			case "dry run":
				dry := true
				cfg.AutoResponse.DryRun = &dry
			}
			a := withAdmission(t)
			a.executes = true
			_, err := ApplyBlock(cfg, ApplyBlockRequest{IP: ip, Entry: admission.EntryIncident, TTL: time.Hour})
			if !errors.Is(err, ErrBlockTakenByAdmission) {
				t.Fatal(err)
			}
			osFS = originalFS
			if n := len(loadBlockState(cfg.StatePath).IPs); n != 1 {
				t.Fatalf("tracker has %d rows, want original row", n)
			}
			if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || len(loadPermBlockTracker(cfg.StatePath).IPs[ip]) != 0 {
				t.Fatal("accepted request settled an ineligible claim")
			}
		})
	}
}

func TestCentralClaimReadsAfterTakingStateLock(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.82"
	centralBlockOf(t, cfg, ip)
	a := withAdmission(t)
	a.executes = true
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = cleanupQueueReadHook{OS: prev, path: filepath.Join(cfg.StatePath, centralBlocksFile), read: func() {
		if blockStateMu.TryLock() {
			blockStateMu.Unlock()
			t.Fatal("lookup can miss a concurrent central block before its claim is written")
		}
	}}
	_, err := ApplyBlock(cfg, ApplyBlockRequest{IP: ip, Entry: admission.EntryIncident, TTL: time.Hour})
	if !errors.Is(err, ErrBlockTakenByAdmission) {
		t.Fatal(err)
	}
	osFS = prev
	wantLocal(t, cfg, ip, 1)
}

func TestCentralClaimWriteFailureDoesNotDoubleStrike(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.83"
	centralBlockOf(t, cfg, ip)
	// Prevent the atomic writer from replacing the claims file while
	// leaving the other state files writable.
	obstruction := filepath.Join(cfg.StatePath, centralBlocksFile+".tmp")
	if err := os.Mkdir(obstruction, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(obstruction, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	f := wafFinding(ip)
	AutoBlockIPs(cfg, []alert.Finding{f})
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
		t.Fatal("failed claims write unexpectedly succeeded")
	}
	if err := os.Rename(obstruction, filepath.Join(cfg.StatePath, "saved")); err != nil {
		t.Fatal(err)
	}
	AutoBlockIPs(cfg, []alert.Finding{f})
	wantLocal(t, cfg, ip, 1)
}

func TestCentralClaimUsesLocalEvidence(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now().UTC()
	setAutoBlockNow(t, at)
	const ip = "2001:db8::1"
	centralBlockOf(t, cfg, ip)
	localAt := at.Add(time.Hour)
	setAutoBlockNow(t, localAt)
	req := ApplyBlockRequest{IP: "2001:db8:0:0:0:0:0:1", Entry: admission.EntryIncident, TTL: time.Hour, FindingID: "local"}
	a := withAdmission(t)
	a.executes = true
	if _, err := ApplyBlock(cfg, req); !errors.Is(err, ErrBlockTakenByAdmission) {
		t.Fatal(err)
	}
	wantLocal(t, cfg, ip, 1)
	rows := loadBlockState(cfg.StatePath).IPs
	if len(rows) != 1 || rows[0].FindingID != req.FindingID {
		t.Fatalf("rows = %+v, want the local finding", rows)
	}
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || !h.IPs[ip].Equal(localAt) {
		t.Fatalf("history = %+v, %v; want local request at %v", h, err, localAt)
	}
}

func TestCentralClaimPendingProtectsInfra(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.84"
	centralBlockOf(t, cfg, ip)
	cfg.InfraIPs = []string{ip}
	state := loadBlockState(cfg.StatePath)
	f := wafFinding(ip)
	state.Pending = []pendingIP{{IP: ip, Check: f.Check, Severity: f.Severity, FindingID: alert.FindingID(f)}}
	saveBlockState(cfg.StatePath, state)
	AutoBlockIPs(cfg, nil)
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || len(loadPermBlockTracker(cfg.StatePath).IPs[ip]) != 0 {
		t.Fatal("queued request claimed a protected address")
	}
}

func TestCentralClaimRecoversTrackerWrite(t *testing.T) {
	for _, renewal := range []bool{false, true} {
		t.Run(map[bool]string{true: "renewal", false: "threshold"}[renewal], func(t *testing.T) {
			cfg, b := claimSetup(t)
			const ip = "203.0.113.85"
			at := time.Now().UTC()
			setAutoBlockNow(t, at)
			centralBlockOf(t, cfg, ip)
			at = at.Add(time.Hour)
			setAutoBlockNow(t, at)
			cfg.AutoResponse.PermBlockCount = 2
			prior := &permBlockTracker{IPs: map[string][]time.Time{}}
			if renewal {
				prior.LongEnds = map[string]time.Time{ip: at.Add(-time.Hour)}
			} else {
				prior.IPs[ip] = []time.Time{at.Add(-time.Minute)}
			}
			strikes := len(prior.IPs[ip]) + 1
			savePermBlockTracker(cfg.StatePath, prior)
			write := persistAutoBlockState
			t.Cleanup(func() { persistAutoBlockState = write })
			persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
			f := wafFinding(ip)
			AutoBlockIPs(cfg, []alert.Finding{f})
			persistAutoBlockState = write
			setAutoBlockNow(t, at.Add(25*time.Hour))
			AutoBlockIPs(cfg, nil)
			wantLocal(t, cfg, ip, strikes)
			rows := loadBlockState(cfg.StatePath).IPs
			if len(rows) != 1 || rows[0].FindingID != alert.FindingID(f) || !rows[0].ExpiresAt.Equal(at.Add(admission.LongLifetime)) || len(b.promoted) != 1 {
				t.Fatalf("replayed rows = %+v, promotions = %v; want one attributed long block", rows, b.promoted)
			}
		})
	}
}

func TestCentralClaimReadsOlderIPv6Rows(t *testing.T) {
	cfg, blocker := claimSetup(t)
	cfg.AutoResponse.PermBlockCount = 2
	const ip = "2001:db8::11"
	const old = "2001:db8:0:0:0:0:0:11"
	centralBlockOf(t, cfg, ip)
	state := loadBlockState(cfg.StatePath)
	state.IPs[0].IP = old
	saveBlockState(cfg.StatePath, state)
	// An older file keyed the claim by the caller's spelling; put no longer does.
	claims := loadCentralBlocks(cfg.StatePath)
	claims.IPs[old] = claims.IPs[ip]
	delete(claims.IPs, ip)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{old: {time.Now().Add(-time.Hour)}}})
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	wantLocal(t, cfg, ip, 2)
	if len(blocker.promoted) != 1 || blocker.promoted[0] != ip {
		t.Fatalf("promotions = %v, want the canonical address", blocker.promoted)
	}
	if left := len(loadCentralBlocks(cfg.StatePath).IPs); left != 0 {
		t.Fatalf("left %d obsolete address keys", left)
	}
}

// A durable replay can acknowledge the old action after the firewall block ended.
type replayedClaimBlocker struct{ *claimBlocker }

func (b replayedClaimBlocker) BlockIPOutcome(string, string, time.Duration) (firewall.BlockOutcome, error) {
	return firewall.BlockOutcomeNoop, nil
}

func TestCentralClaimNoopRequiresStandingBlock(t *testing.T) {
	cfg, b := claimSetup(t)
	const ip = "203.0.113.86"
	centralBlockOf(t, cfg, ip)
	delete(b.live, ip)
	swapBlocker(t, replayedClaimBlocker{b})
	res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: ip, Entry: admission.EntryIncident, TTL: time.Hour})
	if err != nil || res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("replayed block = %+v, %v", res, err)
	}
	if got := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); got != 0 {
		t.Fatalf("ended block earned %d strikes", got)
	}
}

type claimPolicyBlocker struct {
	*claimBlocker
	row         firewall.BlockedEntry
	softAllowed bool
}

func (b claimPolicyBlocker) AutoBlockSoftAllowed(string) bool { return b.softAllowed }

func (b claimPolicyBlocker) BlockedEntries() ([]firewall.BlockedEntry, error) {
	return []firewall.BlockedEntry{b.row}, nil
}

func TestCentralClaimHonorsCurrentFirewallPolicy(t *testing.T) {
	for _, mode := range []string{"port allow", "operator replacement", "admission replacement", "standing", "advanced lease clock"} {
		t.Run(mode, func(t *testing.T) {
			cfg, b := claimSetup(t)
			const ip = "203.0.113.87"
			centralBlockOf(t, cfg, ip)
			c := loadCentralBlocks(cfg.StatePath).IPs[ip]
			policy := claimPolicyBlocker{claimBlocker: b, row: firewall.BlockedEntry{IP: ip, Reason: c.Reason, Automatic: true, BlockedAt: c.BlockedAt, ExpiresAt: c.ExpiresAt}}
			switch mode {
			case "advanced lease clock":
				policy.row.BlockedAt = c.BlockedAt.Add(time.Minute)
			case "port allow":
				policy.softAllowed = true
			case "operator replacement":
				policy.row.Automatic = false
			case "admission replacement":
				policy.row.ActionID = "admission"
			}
			swapBlocker(t, policy)
			AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
			if mode == "standing" || mode == "advanced lease clock" {
				wantLocal(t, cfg, ip, 1)
				return
			}
			if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 0 {
				t.Fatalf("%s earned %d strikes", mode, n)
			}
		})
	}
}

func TestCentralClaimRetriesUnreadableStrikes(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.89"
	centralBlockOf(t, cfg, ip)
	prior := time.Now().Add(-time.Hour)
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {prior}}})
	previous := osFS
	t.Cleanup(func() { osFS = previous })
	osFS = &retryQueueReadFailure{OS: previous, path: filepath.Join(cfg.StatePath, "permblock_tracker.json"), calls: 1, fail: true}
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	osFS = previous
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 2)
	got := loadPermBlockTracker(cfg.StatePath).IPs[ip]
	if !got[0].Equal(prior) {
		t.Fatalf("lost original strike at %v: got %v", prior, got)
	}
}

func TestCentralSourceOnlyRequestCannotClaim(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "203.0.113.90"
	centralBlockOf(t, cfg, ip)
	req := centralBlockRequest(ip)
	req.Entry = 0
	res, err := ApplyBlock(cfg, req)
	if err != nil || res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("central request = %+v, %v", res, err)
	}
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || len(loadPermBlockTracker(cfg.StatePath).IPs[ip]) != 0 {
		t.Fatal("central request claimed its own block")
	}
}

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

func TestAdmissionDeliveryDeduplicatesAddressAliases(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now()
	b := AdmissionBlock{IP: "2001:db8::1", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
	b.IP = "2001:0db8:0:0:0:0:0:1"
	if notices := RecordAdmissionBlocks(cfg, []AdmissionBlock{b}); len(notices) != 0 {
		t.Fatalf("replayed delivery emitted %d notices", len(notices))
	}
	wantLocal(t, cfg, "2001:db8::1", 1)
}

func TestFlushKeepsClaimsOnTrackerWriteFailure(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "192.0.2.19"
	centralBlockOf(t, cfg, ip)
	write := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = write })
	persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
	if err := flushAutoBlockStateForTest(t, cfg.StatePath); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	if !loadCentralBlocks(cfg.StatePath).hasLegacy(ip) {
		t.Fatal("lost ownership while the old tracker was still on disk")
	}
}

func TestCentralWriteFailureDoesNotPublishTracker(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "192.0.2.21"
	path := filepath.Join(cfg.StatePath, centralBlocksFile+".tmp")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := ApplyBlock(cfg, centralBlockRequest(ip))
	if err == nil || len(loadBlockState(cfg.StatePath).IPs) != 0 {
		t.Fatalf("failed ownership write published a tracker row or returned success: %v", err)
	}
}

type localAdmissionProof struct {
	EvidenceAdmission
	ip string
}

func (p localAdmissionProof) AdmissionBlockOwnership(rows map[string]firewall.BlockedEntry, pending, local map[string]bool) error {
	if e := rows[p.ip]; e.ActionID == "verified" {
		local[p.ip] = true
	}
	return nil
}

func TestRecordedCentralBlockFollowsAdmissionClaim(t *testing.T) {
	for _, netblock := range []bool{false, true} {
		cfg, _ := claimSetup(t)
		cfg.AutoResponse.NetBlock = netblock
		at := time.Now()
		localAt := at.Add(time.Minute)
		setAutoBlockNow(t, localAt)
		const ip = "203.0.113.11"
		b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
		b.rows = []firewall.BlockedEntry{{IP: ip, Reason: "central", ActionID: "verified", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}}
		b.live[ip] = struct{}{}
		swapBlocker(t, b)
		delivery := []AdmissionBlock{{IP: ip, ActionID: "verified", Reason: "central", CentralOnly: true, FindingID: "central", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}}
		RecordAdmissionBlocks(cfg, delivery)
		prev := getResponseAdmission()
		t.Cleanup(func() { SetResponseAdmission(prev) })
		SetResponseAdmission(AdmitFindings(localAdmissionProof{ip: ip}))
		write := persistAutoBlockState
		t.Cleanup(func() { persistAutoBlockState = write })
		persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
		AutoBlockIPs(cfg, nil)
		persistAutoBlockState = write
		setAutoBlockNow(t, localAt.Add(time.Minute))
		AutoBlockIPs(cfg, nil)
		if got := RecordAdmissionBlocks(cfg, delivery); len(got) != 0 {
			t.Fatalf("replayed delivery emitted %d notices", len(got))
		}
		wantLocal(t, cfg, ip, 1)
		state := loadBlockState(cfg.StatePath)
		if len(state.IPs) != 1 || state.IPs[0].FindingID != "" {
			t.Fatalf("the local block inherited central evidence: %+v", state.IPs)
		}
		if netblock {
			h, err := loadNetblockHistory(cfg.StatePath)
			if err != nil || !h.IPs[ip].Equal(localAt) {
				t.Fatalf("history = %+v, %v, want the local claim at %v", h, err, localAt)
			}
		}
	}
}

func TestLocalRequestSkipsReplacedTrackerClaim(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now()
	setAutoBlockNow(t, at)
	const ip = "192.0.2.31"
	centralBlockOf(t, cfg, ip)
	state := loadBlockState(cfg.StatePath)
	state.IPs = append(state.IPs, blockedIP{IP: ip, BlockedAt: at.Add(time.Minute), ExpiresAt: at.Add(time.Hour), FindingID: "replacement"})
	saveBlockState(cfg.StatePath, state)
	setAutoBlockNow(t, at.Add(2*time.Minute))
	req := ApplyBlockRequest{IP: ip, TTL: time.Hour, FindingID: "local"}
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	wantLocal(t, cfg, ip, 0)
}

func TestNetblockRetainsOneHistoryPerAddress(t *testing.T) {
	cfg, b := claimSetup(t)
	at := time.Now()
	const ip, alias = "2001:db8::3", "2001:db8:0:0:0:0:0:3"
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{IPs: map[string]time.Time{alias: at}, Active: map[string]bool{alias: true}})
	b.live[ip] = struct{}{}
	AutoBlockIPs(cfg, nil)
	h := mustLoadNetblockHistory(t, cfg.StatePath)
	if len(h.IPs) != 1 || !h.IPs[ip].Equal(at) {
		t.Fatalf("history for one address = %+v", h)
	}
	if err := ForgetNetblockHistory(cfg.StatePath, alias, nil); err != nil {
		t.Fatal(err)
	}
	h = mustLoadNetblockHistory(t, cfg.StatePath)
	if len(h.IPs) != 0 {
		t.Fatalf("history after removing address = %+v", h)
	}
}

func TestExpiredCentralRowCannotSupplyReplacementEvidence(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now()
	setAutoBlockNow(t, at)
	const ip = "192.0.2.32"
	req := centralBlockRequest(ip)
	req.FindingID = "central-evidence"
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	now := at.Add(25 * time.Hour)
	setAutoBlockNow(t, now)
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker(), rows: []firewall.BlockedEntry{{IP: ip, BlockedAt: now, Reason: "operator"}}}
	b.live[ip] = struct{}{}
	swapBlocker(t, b)
	AutoBlockIPs(cfg, nil)
	h := mustLoadNetblockHistory(t, cfg.StatePath)
	if !h.IPs[ip].Equal(now) || len(loadBlockState(cfg.StatePath).IPs) != 0 {
		t.Fatalf("replacement inherited evidence from an expired central block: %+v", h.IPs)
	}
}

func TestReplayKeepsVerifiedExtensionAfterPolicyChange(t *testing.T) {
	cfg, b := claimSetup(t)
	at := time.Now()
	setAutoBlockNow(t, at)
	const ip = "192.0.2.39"
	centralBlockOf(t, cfg, ip)
	c := loadCentralBlocks(cfg.StatePath).IPs[ip]
	localAt := at.Add(time.Hour)
	setAutoBlockNow(t, localAt)
	cfg.AutoResponse.PermBlockCount = 2
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {at}}})
	policy := &claimPolicyBlocker{claimBlocker: b, row: firewall.BlockedEntry{IP: ip, Reason: c.Reason, Automatic: true, BlockedAt: at, ExpiresAt: c.ExpiresAt}}
	swapBlocker(t, policy)
	write := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = write })
	persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	if len(b.promoted) != 1 || loadCentralBlocks(cfg.StatePath).IPs[ip].Local == nil {
		t.Fatal("expected a verified extension awaiting tracker persistence")
	}
	// The kernel may have accepted the extension before its deadline was saved.
	tracker := loadPermBlockTracker(cfg.StatePath)
	delete(tracker.LongEnds, ip)
	savePermBlockTracker(cfg.StatePath, tracker)
	end := localAt.Add(admission.LongLifetime)
	policy.row.Reason, policy.row.ExpiresAt = "PERMBLOCK: repeat", end
	cfg.AutoResponse.PermBlock = false
	persistAutoBlockState = write
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 2)
	if got := loadPermBlockTracker(cfg.StatePath).LongEnds[ip]; !got.Equal(end) {
		t.Fatalf("recovered repeat-offender deadline = %v, want %v", got, end)
	}
	if got := loadBlockState(cfg.StatePath).IPs[0].ExpiresAt; !got.Equal(end) || len(b.promoted) != 1 {
		t.Fatalf("recovered deadline = %v, promotions = %v, want %v and one promotion", got, b.promoted, end)
	}
}

func TestPruneKeepsSettledClaimUntilTrackerCommit(t *testing.T) {
	at := time.Now()
	const ip = "192.0.2.40"
	localAt := at.Add(time.Hour)
	c := centralBlock{BlockedAt: at, ExpiresAt: at.Add(2 * time.Hour), Local: &localBlockClaim{At: localAt}, settled: true}
	claims := &centralBlocks{IPs: map[string]centralBlock{ip: c}}
	state := &blockState{IPs: []blockedIP{{IP: ip, BlockedAt: localAt, ExpiresAt: c.ExpiresAt}}}
	claims.prune(state, localAt)
	if !claims.IPs[ip].settled {
		t.Fatal("pruning lost a replay record before the tracker commit")
	}
}

func TestDamagedLocalClaimDoesNotRewriteTracker(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "192.0.2.41"
	centralBlockOf(t, cfg, ip)
	before := loadBlockState(cfg.StatePath).IPs[0]
	claims := loadCentralBlocks(cfg.StatePath)
	c := claims.IPs[ip]
	c.Local = &localBlockClaim{}
	claims.put(ip, c)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 0)
	if row := loadBlockState(cfg.StatePath).IPs[0]; !row.BlockedAt.Equal(before.BlockedAt) {
		t.Fatalf("malformed claim changed block start from %v to %v", before.BlockedAt, row.BlockedAt)
	}
}

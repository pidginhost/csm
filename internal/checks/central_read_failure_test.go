package checks

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

type deniedClaimsOS struct{ OS }

func (s deniedClaimsOS) ReadFile(name string) ([]byte, error) {
	if filepath.Base(name) == centralBlocksFile {
		return nil, os.ErrPermission
	}
	return s.OS.ReadFile(name)
}

func denyClaims(t *testing.T) func() {
	t.Helper()
	prev := osFS
	withMockOS(t, deniedClaimsOS{prev})
	return func() { osFS = prev }
}

func TestCentralClaimsRecoverAppliedBlockAfterReadFailure(t *testing.T) {
	cfg, b := claimSetup(t)
	const old, fresh = "192.0.2.45", "192.0.2.46"
	centralBlockOf(t, cfg, old)
	path := filepath.Join(cfg.StatePath, centralBlocksFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recoverRead := denyClaims(t)
	var res ApplyBlockResult
	log := captureStderr(t, func() { res, err = ApplyBlock(cfg, centralBlockRequest(fresh)) })
	if !strings.Contains(log, "deferring ownership writes") || !strings.Contains(log, centralBlocksFile) {
		t.Errorf("missing deferred ownership diagnostic: %s", log)
	}
	if !errors.Is(err, os.ErrPermission) || res.Outcome != firewall.BlockOutcomeLive || !b.IsBlocked(fresh) {
		t.Fatalf("block during read failure = %+v, %v", res, err)
	}
	if !trackerHas(t, cfg, fresh) {
		t.Error("live block lost its tracker row")
	}
	AutoBlockIPs(cfg, nil)
	h := mustLoadNetblockHistory(t, cfg.StatePath)
	if h.IPs[fresh].IsZero() || h.IPs[old].IsZero() {
		t.Errorf("blocks missing from local subnet counts during read failure: %v", h.IPs)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("primary inventory changed during denied reads (read error %v)", err)
	}
	recoverRead()
	ips, err := CentralClaims(cfg)
	if err != nil || len(ips) != 2 || ips[0] != old || ips[1] != fresh {
		t.Fatalf("recovered ownership = %v, %v", ips, err)
	}
}

func TestCentralClaimsRecoverLocalRequestBeforeLift(t *testing.T) {
	for _, path := range []string{"direct", "scan", "pending", "admitted"} {
		t.Run(path, func(t *testing.T) {
			cfg, e, _ := liftSetup(t)
			const ip = "192.0.2.47"
			centralBlockOf(t, cfg, ip)
			recoverRead := denyClaims(t)
			f := wafFinding(ip)
			switch path {
			case "scan":
				AutoBlockIPs(cfg, []alert.Finding{f})
			case "pending":
				state := loadBlockState(cfg.StatePath)
				state.Pending = []pendingIP{{IP: ip, FindingID: alert.FindingID(f), Check: f.Check, Severity: f.Severity, QueuedAt: time.Now()}}
				saveBlockState(cfg.StatePath, state)
				AutoBlockIPs(cfg, nil)
			default:
				req := timeoutBlockRequest(ip)
				if path == "admitted" {
					withAdmission(t).executes = true
					req.Entry = admission.EntryIncident
					req.TTL = time.Hour
				}
				req.FindingID = alert.FindingID(f)
				_, err := ApplyBlock(cfg, req)
				if (path == "admitted" && !errors.Is(err, ErrBlockTakenByAdmission)) || (path == "direct" && err != nil) {
					t.Fatal(err)
				}
			}
			if res, err := LiftCentral(cfg, ip, "withdrawn"); !errors.Is(err, os.ErrPermission) || res.Block {
				t.Fatalf("lift with unreadable claims = %+v, %v", res, err)
			}
			recoverRead()
			if res := liftOf(t, cfg, ip); !res.Local || res.Block || !e.IsBlocked(ip) {
				t.Fatalf("lost local request on recovery: %+v", res)
			}
			AutoBlockIPs(cfg, nil)
			AutoBlockIPs(cfg, nil)
			wantLocal(t, cfg, ip, 1)
			rows := loadBlockState(cfg.StatePath).IPs
			if len(rows) != 1 || rows[0].FindingID != alert.FindingID(f) {
				t.Fatalf("recovered tracker = %+v", rows)
			}
		})
	}
}

func TestAdmissionClaimsRecoverMixedBatchAfterReadFailure(t *testing.T) {
	cfg, b := claimSetup(t)
	at := time.Now().UTC()
	const old, fresh, other = "192.0.2.48", "192.0.2.49", "192.0.2.50"
	block := func(ip string, central bool) AdmissionBlock {
		b.live[ip] = struct{}{}
		return AdmissionBlock{IP: ip, ActionID: "action-" + ip, BlockedAt: at, ExpiresAt: at.Add(time.Hour), CentralOnly: central}
	}
	owned := block(old, true)
	RecordAdmissionBlocks(cfg, []AdmissionBlock{owned})
	recoverRead := denyClaims(t)
	batch := []AdmissionBlock{block(fresh, true), block(other, false)}
	if got := RecordAdmissionBlocks(cfg, batch); len(got) != 2 {
		t.Errorf("mixed batch emitted %d findings, want 2", len(got))
	}
	notice := admission.BlockClaim{IP: old, EffectRef: admission.EffectRef{Action: admission.ActionID(owned.ActionID), ExpiresAt: owned.ExpiresAt}}
	RecordAdmissionClaims(cfg, []admission.BlockClaim{notice})
	recoverRead()
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, old, 1)
	RecordAdmissionClaims(cfg, []admission.BlockClaim{notice})
	if got := RecordAdmissionBlocks(cfg, batch); len(got) != 0 {
		t.Errorf("duplicate batch emitted %d findings", len(got))
	}
	wantLocal(t, cfg, other, 1)
	wantLocal(t, cfg, old, 1)
	if c := loadCentralBlocks(cfg.StatePath).IPs[fresh]; c.ActionID != batch[0].ActionID || !c.Admission || len(loadPermBlockTracker(cfg.StatePath).IPs[fresh]) != 0 {
		t.Fatalf("recovered ownership = %+v", c)
	}
}

func TestCentralClaimsDeferLocalRequestBeforeTrackerWrite(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "192.0.2.51"
	centralBlockOf(t, cfg, ip)
	recoverRead := denyClaims(t)
	write := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = write })
	persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	persistAutoBlockState = write
	recoverRead()
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 1)
}

func TestCentralClaimsReplaceMissingOrDamagedInventory(t *testing.T) {
	for name, contents := range map[string]string{"missing": "", "malformed": "{", "invalid": `{"ips":{"192.0.2.52":{}}}`} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := claimSetup(t)
			if contents != "" {
				if err := os.WriteFile(filepath.Join(cfg.StatePath, centralBlocksFile), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const ip = "192.0.2.53"
			centralBlockOf(t, cfg, ip)
			claims, err := readCentralBlocks(cfg.StatePath)
			if err != nil || len(claims.IPs) != 1 || !claims.hasLegacy(ip) {
				t.Fatalf("written inventory = %+v, %v", claims.IPs, err)
			}
		})
	}
}

func TestCentralClaimsKeepNewWorkDuringRecoveryWriteFailure(t *testing.T) {
	cfg, b := claimSetup(t)
	const old, first, next = "192.0.2.54", "192.0.2.55", "192.0.2.56"
	centralBlockOf(t, cfg, old)
	recoverRead := denyClaims(t)
	if _, err := ApplyBlock(cfg, centralBlockRequest(first)); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	recoverRead()
	// Hold the primary atomic write, while the pending file remains writable.
	tmp := filepath.Join(cfg.StatePath, centralBlocksFile+".tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if res, err := ApplyBlock(cfg, centralBlockRequest(next)); err == nil || res.Outcome != firewall.BlockOutcomeLive || !b.IsBlocked(next) {
		t.Fatalf("block during recovery = %+v, %v", res, err)
	}
	if err := os.Rename(tmp, tmp+".aside"); err != nil {
		t.Fatal(err)
	}
	got, err := CentralClaims(cfg)
	if err != nil || len(got) != 3 || got[0] != old || got[1] != first || got[2] != next {
		t.Fatalf("recovered ownership = %v, %v", got, err)
	}
}

func TestAdmissionClaimUnmatchedNoticeCannotPoisonRecovery(t *testing.T) {
	cfg, _ := claimSetup(t)
	const ip = "192.0.2.57"
	centralBlockOf(t, cfg, ip)
	recoverRead := denyClaims(t)
	RecordAdmissionClaims(cfg, []admission.BlockClaim{{IP: ip, EffectRef: admission.EffectRef{ExpiresAt: time.Now().Add(time.Hour)}}})
	recoverRead()
	ips, err := CentralClaims(cfg)
	if err != nil || len(ips) != 1 || ips[0] != ip {
		t.Fatalf("notice without an action changed ownership: %v, %v", ips, err)
	}
}

func TestCentralClaimsKeepPendingStrikeForStandingBlock(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now()
	setAutoBlockNow(t, at)
	recoverRead := denyClaims(t)
	const ip = "192.0.2.58"
	if _, err := ApplyBlock(cfg, centralBlockRequest(ip)); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	setAutoBlockNow(t, at.Add(time.Hour))
	if _, err := ApplyBlock(cfg, timeoutBlockRequest(ip)); err != nil {
		t.Fatal(err)
	}
	// The engine uses its own clock and still reports the block standing.
	setAutoBlockNow(t, at.Add(25*time.Hour))
	if _, err := ApplyBlock(cfg, centralBlockRequest("192.0.2.59")); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	recoverRead()
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 1)
}

func TestAdmissionClaimsLocalDeliveryNeedsNoOwnershipWrite(t *testing.T) {
	cfg, _ := claimSetup(t)
	at := time.Now()
	b := AdmissionBlock{IP: "192.0.2.60", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	// Ownership cannot be read or written, but the tracker is writable.
	if err := os.Mkdir(filepath.Join(cfg.StatePath, centralBlocksFile), 0700); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		findings := RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
		if len(findings) != 1-i || len(loadPermBlockTracker(cfg.StatePath).IPs[b.IP]) != 1 {
			t.Fatalf("local delivery %d: %d findings, strikes %v", i, len(findings), loadPermBlockTracker(cfg.StatePath).IPs[b.IP])
		}
	}
}

func TestCentralClaimsHoldInventoryWhilePendingIsDamaged(t *testing.T) {
	cfg, _ := claimSetup(t)
	const old, fresh = "192.0.2.61", "192.0.2.62"
	centralBlockOf(t, cfg, old)
	path := filepath.Join(cfg.StatePath, centralBlocksFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(cfg.StatePath, deferredClaimsFile)
	if err := os.WriteFile(pending, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := CentralClaims(cfg); err == nil || !strings.Contains(err.Error(), pending) {
		t.Fatalf("damaged pending file read = %v, want an error naming %s", err, pending)
	}
	if _, err := ApplyBlock(cfg, centralBlockRequest(fresh)); err == nil {
		t.Fatal("central block recorded ownership past a damaged pending file")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("inventory replaced while the pending file was damaged (read error %v)", err)
	}
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	if ips, err := CentralClaims(cfg); err != nil || len(ips) != 1 || ips[0] != old {
		t.Fatalf("ownership after repair = %v, %v", ips, err)
	}
}

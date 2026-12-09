package checks

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// An applied central block and a later local claim of it end with no claim
// and one legacy strike, whichever reaches the tracker first. A repeated
// notice changes nothing.
func TestAppliedCentralBlockFollowsLaterLocalClaim(t *testing.T) {
	for _, order := range []string{"row first", "claim first"} {
		t.Run(order, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.AutoResponse.PermBlock = true
			applyBlockTestSetup(t, &outcomeStubBlocker{})
			const ip = "198.51.100.61"
			at := time.Now().UTC()
			claim := admission.BlockClaim{IP: ip, EffectRef: admission.EffectRef{Action: "act_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: at.Add(time.Hour)}}
			b := AdmissionBlock{ActionID: string(claim.Action), IP: ip, Reason: "CSM central: listed", FindingID: "0123456789abcdef", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
			if order == "row first" {
				b.CentralOnly = true
				RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
				if c, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || !c.Admission {
					t.Fatal("an applied central block left no claim")
				}
				if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 0 {
					t.Fatalf("an applied central block earned %d strikes", n)
				}
				RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
			} else {
				// The ledger cleared the mark before delivery read the row.
				RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
				RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
			}
			RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
			if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; ok {
				t.Fatal("a claimed block still counts as central")
			}
			if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 1 {
				t.Fatalf("strikes = %d, want 1", n)
			}
		})
	}
}

// A scan that settled a claim from the ledger leaves its stamp behind when
// its tracker write fails. A later notice replays that stamp and never
// counts the strike twice.
func TestAdmissionClaimNoticeReplaysAScanStrike(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	applyBlockTestSetup(t, &outcomeStubBlocker{})
	const ip = "198.51.100.63"
	at := time.Now().UTC()
	stamp := at.Add(time.Minute)
	claim := admission.BlockClaim{IP: ip, EffectRef: admission.EffectRef{Action: "act_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", ExpiresAt: at.Add(time.Hour)}}
	RecordAdmissionBlocks(cfg, []AdmissionBlock{{ActionID: string(claim.Action), IP: ip, Reason: "CSM central: listed", CentralOnly: true, BlockedAt: at, ExpiresAt: claim.ExpiresAt}})
	claims := loadCentralBlocks(cfg.StatePath)
	c, ok := claims.IPs[ip]
	if !ok {
		t.Fatal("the applied central block recorded no ownership")
	}
	c.Local = &localBlockClaim{At: stamp}
	claims.put(ip, c)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	count, interval := PermBlockLimits(cfg)
	if _, _, err := recordPermBlockStrike(cfg.StatePath, ip, count, interval, stamp, true); err != nil {
		t.Fatal(err)
	}
	RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; ok {
		t.Fatal("a replayed claim still counts as central")
	}
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 1 {
		t.Fatalf("strikes = %d, want 1", n)
	}
}

// A claim notice leaves a legacy central block to the legacy claim path.
func TestAdmissionClaimLeavesLegacyCentralBlock(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	applyBlockTestSetup(t, &outcomeStubBlocker{})
	const ip = "198.51.100.62"
	at := time.Now().UTC()
	claim := admission.BlockClaim{IP: ip, EffectRef: admission.EffectRef{Action: "act_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: at.Add(time.Hour)}}
	claims := loadCentralBlocks(cfg.StatePath)
	claims.put(ip, centralBlock{Reason: "CSM central: listed", BlockedAt: at, ExpiresAt: at.Add(time.Hour)})
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
		t.Fatal("an admission claim notice dropped a legacy central block")
	}
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 0 {
		t.Fatalf("strikes = %d, want 0", n)
	}
}

func TestAdmissionClaimRequiresRecordedBlock(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	applyBlockTestSetup(t, &outcomeStubBlocker{})
	const ip = "198.51.100.63"
	at := time.Now().UTC()
	claim := admission.BlockClaim{IP: ip, EffectRef: admission.EffectRef{Action: "act_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: at.Add(time.Hour)}}
	b := AdmissionBlock{ActionID: string(claim.Action), IP: ip, CentralOnly: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	// Ownership reached disk, but the tracker write failed before the
	// row's duplicate marker. Its local replay still owes the strike.
	claims := loadCentralBlocks(cfg.StatePath)
	claims.put(ip, centralBlock{ActionID: string(claim.Action), Admission: true, BlockedAt: at, ExpiresAt: b.ExpiresAt})
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	RecordAdmissionClaims(cfg, []admission.BlockClaim{claim})
	b.CentralOnly = false
	RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 1 {
		t.Fatalf("interrupted delivery and replay earned %d strikes, want one", n)
	}
}

func TestAdmissionOwnershipWritePrecedesTracker(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	applyBlockTestSetup(t, &outcomeStubBlocker{})
	at := time.Now().UTC()
	b := AdmissionBlock{IP: "203.0.113.56", ActionID: "act_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", CentralOnly: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	path := filepath.Join(cfg.StatePath, centralBlocksFile)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{b}); len(got) != 0 {
		t.Errorf("failed ownership write emitted %d findings", len(got))
	}
	if err := os.Rename(path, path+".aside"); err != nil {
		t.Fatal(err)
	}
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{b}); len(got) != 1 {
		t.Errorf("replay emitted %d findings, want one", len(got))
	}
	RecordAdmissionClaims(cfg, []admission.BlockClaim{{IP: b.IP, EffectRef: admission.EffectRef{Action: admission.ActionID(b.ActionID), ExpiresAt: b.ExpiresAt}}})
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[b.IP]); n != 1 {
		t.Fatalf("replayed central block earned %d strikes after its claim, want one", n)
	}
}

package checks

import (
	"testing"
	"time"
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
			b := AdmissionBlock{IP: ip, Reason: "CSM central: listed", FindingID: "0123456789abcdef", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
			if order == "row first" {
				b.CentralOnly = true
				RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
				if c, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok || !c.Admission {
					t.Fatal("an applied central block left no claim")
				}
				if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 0 {
					t.Fatalf("an applied central block earned %d strikes", n)
				}
				RecordAdmissionClaims(cfg, []string{ip})
			} else {
				// The ledger cleared the mark before delivery read the row.
				RecordAdmissionClaims(cfg, []string{ip})
				RecordAdmissionBlocks(cfg, []AdmissionBlock{b})
			}
			RecordAdmissionClaims(cfg, []string{ip})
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
	claims := loadCentralBlocks(cfg.StatePath)
	claims.put(ip, centralBlock{Reason: "CSM central: listed", BlockedAt: at, ExpiresAt: at.Add(time.Hour), Admission: true, Local: &localBlockClaim{At: stamp}})
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	count, interval := PermBlockLimits(cfg)
	if _, _, err := recordPermBlockStrike(cfg.StatePath, ip, count, interval, stamp, true); err != nil {
		t.Fatal(err)
	}
	RecordAdmissionClaims(cfg, []string{ip})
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
	claims := loadCentralBlocks(cfg.StatePath)
	claims.put(ip, centralBlock{Reason: "CSM central: listed", BlockedAt: at, ExpiresAt: at.Add(time.Hour)})
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	RecordAdmissionClaims(cfg, []string{ip})
	if _, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]; !ok {
		t.Fatal("an admission claim notice dropped a legacy central block")
	}
	if n := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); n != 0 {
		t.Fatalf("strikes = %d, want 0", n)
	}
}

package checks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// outcomeStubBlocker returns a fixed outcome/error and records calls. It
// implements the optional interfaces the chokepoint consults so tests can
// exercise the Cloudflare warning and permblock promotion paths.
type outcomeStubBlocker struct {
	outcome  firewall.BlockOutcome
	err      error
	calls    []blockCall
	cfCovers bool
	promoted []string
}

func (b *outcomeStubBlocker) BlockIP(ip, reason string, timeout time.Duration) error {
	_, err := b.BlockIPOutcome(ip, reason, timeout)
	return err
}

func (b *outcomeStubBlocker) BlockIPOutcome(ip, reason string, timeout time.Duration) (firewall.BlockOutcome, error) {
	b.calls = append(b.calls, blockCall{ip: ip, reason: reason, timeout: timeout})
	return b.outcome, b.err
}

func (b *outcomeStubBlocker) UnblockIP(string) error { return nil }
func (b *outcomeStubBlocker) IsBlocked(string) bool  { return false }

func (b *outcomeStubBlocker) CloudflareCovers(string) bool { return b.cfCovers }

func (b *outcomeStubBlocker) LengthenBlockWithFindingID(ip, _, _ string, timeout time.Duration) (firewall.BlockOutcome, error) {
	if timeout != admission.LongLifetime {
		return firewall.BlockOutcomeNoop, fmt.Errorf("lengthened to %v, want %v", timeout, admission.LongLifetime)
	}
	b.promoted = append(b.promoted, ip)
	return firewall.BlockOutcomeLive, nil
}

func applyBlockTestSetup(t *testing.T, b IPBlocker) {
	t.Helper()
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	oldBlocker := getIPBlocker()
	SetIPBlocker(b)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })
}

// A live outcome must leave the same evidence trail a scan auto-block
// leaves: threat-DB row, blocked-IPs tracker entry, and a Critical
// auto_block finding carrying the human reason.
func TestApplyBlockLiveRecordsEvidence(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)

	res, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP:           "203.0.113.50",
		EngineReason: "CSM challenge-timeout: wp brute",
		Reason:       "challenge timeout after wp brute",
		TTL:          time.Hour,
		Source:       BlockSourceChallenge,
	})
	if err != nil {
		t.Fatalf("ApplyBlock: %v", err)
	}
	if res.Outcome != firewall.BlockOutcomeLive {
		t.Fatalf("outcome = %q, want live", res.Outcome)
	}
	if len(blocker.calls) != 1 || blocker.calls[0].reason != "CSM challenge-timeout: wp brute" {
		t.Fatalf("engine calls = %+v, want one call with the engine reason", blocker.calls)
	}

	if _, found := GetThreatDB().Lookup("203.0.113.50"); !found {
		t.Error("live block left no threat-DB row")
	}
	state := loadBlockState(cfg.StatePath)
	if len(state.IPs) != 1 || state.IPs[0].IP != "203.0.113.50" {
		t.Fatalf("tracker IPs = %+v, want the blocked IP", state.IPs)
	}
	if state.IPs[0].ExpiresAt.Before(time.Now().Add(50 * time.Minute)) {
		t.Errorf("tracker expiry = %v, want ~1h out", state.IPs[0].ExpiresAt)
	}

	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want exactly one", res.Findings)
	}
	f := res.Findings[0]
	if f.Check != "auto_block" || f.Severity != alert.Critical {
		t.Errorf("finding check/severity = %s/%s, want auto_block/Critical", f.Check, f.Severity)
	}
	if !strings.Contains(f.Message, "AUTO-BLOCK: 203.0.113.50 blocked") {
		t.Errorf("finding message = %q, want the standard AUTO-BLOCK form", f.Message)
	}
	if !strings.Contains(f.Details, "Reason: challenge timeout after wp brute") {
		t.Errorf("finding details = %q, want the human reason", f.Details)
	}
	if f.SourceIP != "203.0.113.50" {
		t.Errorf("finding SourceIP = %q, want structured IP", f.SourceIP)
	}
}

// Dry-run must stay observable but evidence-free: a Warning notice and no
// threat-DB row or tracker entry, mirroring the scan path's contract.
func TestApplyBlockDryRunEmitsNoticeWithoutEvidence(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeDryRun}
	applyBlockTestSetup(t, blocker)

	res, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.51", EngineReason: "CSM auto-block: x", Reason: "x",
		TTL: time.Hour, Source: BlockSourceScan,
	})
	if err != nil {
		t.Fatalf("ApplyBlock: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != alert.Warning ||
		!strings.Contains(res.Findings[0].Message, "[dry-run]") {
		t.Fatalf("findings = %+v, want one dry-run Warning notice", res.Findings)
	}
	if _, found := GetThreatDB().Lookup("203.0.113.51"); found {
		t.Error("dry-run wrote a threat-DB row")
	}
	if state := loadBlockState(cfg.StatePath); len(state.IPs) != 0 {
		t.Errorf("dry-run wrote tracker entries: %+v", state.IPs)
	}
}

// Allowed, allowlisted, and noop outcomes record nothing and stay silent.
func TestApplyBlockNonLiveOutcomesStaySilent(t *testing.T) {
	for _, outcome := range []firewall.BlockOutcome{
		firewall.BlockOutcomeAllowed,
		firewall.BlockOutcomeAllowlisted,
		firewall.BlockOutcomeNoop,
	} {
		t.Run(string(outcome), func(t *testing.T) {
			cfg := pendingTestConfig(t)
			blocker := &outcomeStubBlocker{outcome: outcome}
			applyBlockTestSetup(t, blocker)

			res, err := ApplyBlock(cfg, ApplyBlockRequest{
				IP: "203.0.113.52", EngineReason: "r", Reason: "r",
				TTL: time.Hour, Source: BlockSourceCentral,
			})
			if err != nil {
				t.Fatalf("ApplyBlock: %v", err)
			}
			if len(res.Findings) != 0 {
				t.Fatalf("findings = %+v, want none", res.Findings)
			}
			if _, found := GetThreatDB().Lookup("203.0.113.52"); found {
				t.Error("non-live outcome wrote a threat-DB row")
			}
		})
	}
}

// Engine errors surface to the caller and leave no partial evidence.
func TestApplyBlockErrorLeavesNoEvidence(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{
		outcome: firewall.BlockOutcomeNoop,
		err:     errors.New("netlink receive: no buffer space available"),
	}
	applyBlockTestSetup(t, blocker)

	_, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.53", EngineReason: "r", Reason: "r",
		TTL: time.Hour, Source: BlockSourceIncident,
	})
	if err == nil {
		t.Fatal("engine error not surfaced")
	}
	if _, found := GetThreatDB().Lookup("203.0.113.53"); found {
		t.Error("failed block wrote a threat-DB row")
	}
	if state := loadBlockState(cfg.StatePath); len(state.IPs) != 0 {
		t.Errorf("failed block wrote tracker entries: %+v", state.IPs)
	}
}

// A nil wired blocker is an error, not a silent no-op: callers requeue or
// log, they must not believe the block landed.
func TestApplyBlockWithoutEngineErrors(t *testing.T) {
	cfg := pendingTestConfig(t)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	oldBlocker := getIPBlocker()
	SetIPBlocker(nil)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })

	before := blockOutcomeMetricValue(t, "error", BlockSourceChallenge)
	res, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.54", EngineReason: "r", Reason: "r",
		TTL: time.Hour, Source: BlockSourceChallenge,
	})
	if err == nil {
		t.Fatal("nil engine did not error")
	}
	if res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("outcome = %q, want noop", res.Outcome)
	}
	if got := blockOutcomeMetricValue(t, "error", BlockSourceChallenge); got != before+1 {
		t.Fatalf("error/challenge = %v, want %v", got, before+1)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v, want none", res.Findings)
	}
}

// Chokepoint blocks count toward permanent-block escalation regardless of
// source: N temp blocks within the interval promote the IP, closing the
// gap where challenge/central blocks never advanced the counter.
func TestApplyBlockCountsPermBlockEscalation(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)

	req := ApplyBlockRequest{
		IP: "203.0.113.55", EngineReason: "r", Reason: "r",
		TTL: time.Hour, Source: BlockSourceChallenge,
	}
	res1, err := ApplyBlock(cfg, req)
	if err != nil || len(res1.Findings) != 1 || len(blocker.promoted) != 0 {
		t.Fatalf("first block: err=%v promoted=%v, want no promotion yet", err, blocker.promoted)
	}
	earliest := time.Now().Add(admission.LongLifetime)
	res2, err := ApplyBlock(cfg, req)
	if err != nil {
		t.Fatalf("second block: %v", err)
	}
	if len(blocker.promoted) != 1 || blocker.promoted[0] != "203.0.113.55" {
		t.Fatalf("promoted = %v, want the escalated IP", blocker.promoted)
	}
	match, ok := GetThreatDB().LookupMatch(req.IP)
	rows := loadBlockState(cfg.StatePath).IPs
	latest := time.Now().Add(admission.LongLifetime)
	if !ok || match.ExpiresAt.Before(earliest) || match.ExpiresAt.After(latest) || len(rows) != 2 ||
		rows[1].ExpiresAt.Before(earliest) || rows[1].ExpiresAt.After(latest) {
		t.Fatalf("lengthened evidence: threat=%+v tracker=%+v", match, rows)
	}
	var sawPromotion bool
	for _, f := range res2.Findings {
		if f.Message == "AUTO-PERMBLOCK: 203.0.113.55 block lengthened to 30 days (2 temp blocks)" {
			sawPromotion = true
		}
	}
	if !sawPromotion {
		t.Fatalf("findings = %+v, want an AUTO-PERMBLOCK promotion finding", res2.Findings)
	}
}

func TestApplyBlockProgrammaticConfigUsesDefaultPermBlockCount(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, blocker)

	req := ApplyBlockRequest{
		IP: "203.0.113.57", EngineReason: "r", Reason: "r",
		TTL: time.Hour, Source: BlockSourceChallenge,
	}
	for attempt := 1; attempt <= config.DefaultPermBlockCount; attempt++ {
		if _, err := ApplyBlock(cfg, req); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		wantPromotions := 0
		if attempt == config.DefaultPermBlockCount {
			wantPromotions = 1
		}
		if len(blocker.promoted) != wantPromotions {
			t.Fatalf("attempt %d: promoted = %v, want %d promotion(s)", attempt, blocker.promoted, wantPromotions)
		}
	}
}

// Blocking an IP inside a Cloudflare allow range must carry the standard
// coverage warning in the finding details, same as the scan path.
func TestApplyBlockCarriesCloudflareWarning(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive, cfCovers: true}
	applyBlockTestSetup(t, blocker)

	res, err := ApplyBlock(cfg, ApplyBlockRequest{
		IP: "203.0.113.56", EngineReason: "r", Reason: "r",
		TTL: time.Hour, Source: BlockSourceCentral,
	})
	if err != nil {
		t.Fatalf("ApplyBlock: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Details, firewall.CloudflareCoverageWarning) {
		t.Fatalf("findings = %+v, want the Cloudflare coverage warning", res.Findings)
	}
}

type onceLiveBlocker struct {
	mu      sync.Mutex
	blocked bool
}

func (b *onceLiveBlocker) BlockIP(ip, reason string, timeout time.Duration) error {
	_, err := b.BlockIPOutcome(ip, reason, timeout)
	return err
}

func (b *onceLiveBlocker) BlockIPOutcome(string, string, time.Duration) (firewall.BlockOutcome, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blocked {
		return firewall.BlockOutcomeNoop, nil
	}
	b.blocked = true
	return firewall.BlockOutcomeLive, nil
}

func (b *onceLiveBlocker) UnblockIP(string) error { return nil }
func (b *onceLiveBlocker) IsBlocked(string) bool  { return true }

func TestApplyBlockConcurrentSourcesRecordOneAppliedBlock(t *testing.T) {
	cfg := pendingTestConfig(t)
	blocker := &onceLiveBlocker{}
	applyBlockTestSetup(t, blocker)

	start := make(chan struct{})
	results := make(chan ApplyBlockResult, 2)
	errs := make(chan error, 2)
	for _, source := range []string{BlockSourceChallenge, BlockSourceIncident} {
		go func(source string) {
			<-start
			res, err := ApplyBlock(cfg, ApplyBlockRequest{
				IP: "203.0.113.60", EngineReason: source, Reason: source,
				TTL: time.Hour, Source: source,
			})
			results <- res
			errs <- err
		}(source)
	}
	close(start)

	live, noop, findings := 0, 0, 0
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("ApplyBlock: %v", err)
		}
		res := <-results
		findings += len(res.Findings)
		switch res.Outcome {
		case firewall.BlockOutcomeLive:
			live++
		case firewall.BlockOutcomeNoop:
			noop++
		default:
			t.Fatalf("outcome = %q, want live or noop", res.Outcome)
		}
	}
	if live != 1 || noop != 1 || findings != 1 {
		t.Fatalf("live=%d noop=%d findings=%d, want 1/1/1", live, noop, findings)
	}
	if state := loadBlockState(cfg.StatePath); len(state.IPs) != 1 {
		t.Fatalf("tracker entries = %+v, want one", state.IPs)
	}
}

// Every automatic source blocks only while auto_response.enabled and
// block_ips are on; the refusal leaves no evidence and never reaches the
// engine.
func TestApplyBlockRefusesWhileBlockingIsSwitchedOff(t *testing.T) {
	for _, off := range []string{"enabled", "block_ips"} {
		t.Run(off, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			if off == "enabled" {
				cfg.AutoResponse.Enabled = false
			} else {
				cfg.AutoResponse.BlockIPs = false
			}
			blocker := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
			applyBlockTestSetup(t, blocker)
			for _, source := range []string{BlockSourceChallenge, BlockSourceCentral, BlockSourceIncident} {
				res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: "203.0.113.51", Reason: "r", TTL: time.Hour, Source: source})
				if !errors.Is(err, ErrAutoBlockDisabled) || res.Outcome != firewall.BlockOutcomeNoop || len(res.Findings) != 0 {
					t.Fatalf("%s: %+v, %v", source, res, err)
				}
			}
			if len(blocker.calls) != 0 {
				t.Fatalf("engine called: %+v", blocker.calls)
			}
			if _, found := GetThreatDB().Lookup("203.0.113.51"); found {
				t.Fatal("a refused block left a threat-DB row")
			}
		})
	}
}

func TestAlreadyLongBlockOnlyRecordsStrike(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, b)
	req := ApplyBlockRequest{IP: "2001:db8::44", TTL: admission.LongLifetime, Source: BlockSourceIncident}
	for i := 0; i < 2; i++ {
		res, err := ApplyBlock(cfg, req)
		if err != nil || len(b.promoted) != 0 || len(res.Findings) != 1 {
			t.Fatalf("already long: promotions=%v findings=%+v err=%v", b.promoted, res.Findings, err)
		}
	}
	if got := len(loadPermBlockTracker(cfg.StatePath).IPs[req.IP]); got != 2 {
		t.Fatalf("strikes=%d, want 2", got)
	}
}

func TestRepeatBlockRenewsAfterStrikesLapse(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, b)
	at := time.Now()
	clock := autoBlockNow
	t.Cleanup(func() { autoBlockNow = clock })
	autoBlockNow = func() time.Time { return at }
	req := ApplyBlockRequest{IP: "203.0.113.43", TTL: time.Hour, Source: BlockSourceScan}
	for _, step := range []struct {
		advance time.Duration
		notice  string
	}{
		{0, ""},
		{time.Minute, "(2 temp blocks)"},
		{admission.LongLifetime + time.Hour, "(renewal)"},
		{admission.LongLifetime, "(renewal)"},
		{admission.LongLifetime + admission.LongRenewal, ""},
	} {
		at = at.Add(step.advance)
		res, err := ApplyBlock(cfg, req)
		if err != nil {
			t.Fatal(err)
		}
		if step.notice == "" {
			if len(res.Findings) != 1 {
				t.Fatalf("after %v: got %+v, want only the initial notice", step.advance, res.Findings)
			}
			continue
		}
		if len(res.Findings) != 2 || !strings.HasSuffix(res.Findings[1].Message, step.notice) {
			t.Fatalf("after %v: got %+v, want escalation %s", step.advance, res.Findings, step.notice)
		}
		if end := loadPermBlockTracker(cfg.StatePath).LongEnds[req.IP]; !end.Equal(at.Add(admission.LongLifetime)) {
			t.Fatalf("after %v: recorded long block end %v", step.advance, end)
		}
	}
}

func TestAutomaticBlockRefusesNonPositiveLifetime(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
	applyBlockTestSetup(t, b)
	for _, ttl := range []time.Duration{0, -time.Hour} {
		res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: "192.0.2.72", Source: BlockSourceIncident, TTL: ttl})
		if err == nil || res.Outcome != firewall.BlockOutcomeNoop || len(b.calls) != 0 || len(res.Findings) != 0 {
			t.Fatalf("ttl=%v: calls=%+v result=%+v err=%v", ttl, b.calls, res, err)
		}
	}
}

func TestRangeBookkeepingReportsOnlyItsOwnFailures(t *testing.T) {
	for _, broken := range []string{blockStateFile, netblockHistoryFile} {
		t.Run(broken, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			if err := os.Mkdir(filepath.Join(cfg.StatePath, broken), 0700); err != nil {
				t.Fatal(err)
			}
			before := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal
			now := time.Now()
			findings := RecordAdmissionBlocks(cfg, []AdmissionBlock{{CIDR: "198.51.100.0/24", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}})
			// The range's finding is raised whichever file is broken.
			wantFindings, wantDrops := 1, before
			if broken == netblockHistoryFile {
				wantDrops = before + 1
			}
			if got := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal; got != wantDrops || len(findings) != wantFindings {
				t.Fatalf("findings %d, drops %d; want %d, %d", len(findings), got, wantFindings, wantDrops)
			}
		})
	}
}

func TestAdmissionRangeHistoryPrunesExpiredMarkersAndKeepsLiveOnes(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	now := autoBlockNow()
	old := now.Add(-2 * netblockWindow(cfg))
	expired := "192.0.2.0/24"
	active := AdmissionBlock{CIDR: "198.51.100.0/24", BlockedAt: old, ExpiresAt: now.Add(time.Hour)}
	// Simulate a first delivery on the day this block was applied.
	clock := autoBlockNow
	t.Cleanup(func() { autoBlockNow = clock })
	autoBlockNow = func() time.Time { return old }
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{
		{CIDR: expired, BlockedAt: old, ExpiresAt: old.Add(time.Hour)}, active,
	}); len(got) != 2 {
		t.Fatalf("first delivery produced %d findings", len(got))
	}
	autoBlockNow = clock
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{active}); len(got) != 0 {
		t.Fatalf("replayed live range produced %d duplicate findings", len(got))
	}
	afterReplay, err := loadNetblockHistory(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := afterReplay.Subnets[expired]; ok {
		t.Error("replay left an expired range outside the history window")
	}
	next := AdmissionBlock{CIDR: "203.0.113.0/24", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{next}); len(got) != 1 {
		t.Fatalf("next delivery produced %d findings", len(got))
	}
	history, err := loadNetblockHistory(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := history.Subnets[expired]; ok {
		t.Error("expired range kept outside the history window with escalation off")
	}
	recordNetblockHistory(history, nil, nil, nil, now, netblockWindow(cfg))
	mustSaveNetblockHistory(t, cfg.StatePath, history)
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{active}); len(got) != 0 {
		t.Fatalf("replayed live range produced %d duplicate findings", len(got))
	}
}

// The subnet marker prune keeps the configured window, longer than the
// history admission keeps.
func TestAdmissionRangeHistoryKeepsConfiguredWindow(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.NetBlockWindow = "720h"
	now := autoBlockNow()
	kept := "192.0.2.0/24"
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{IPs: map[string]time.Time{}, Subnets: map[string]time.Time{kept: now.Add(-8 * 24 * time.Hour)}})
	next := AdmissionBlock{CIDR: "203.0.113.0/24", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}
	if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{next}); len(got) != 1 {
		t.Fatalf("delivery produced %d findings", len(got))
	}
	if _, ok := mustLoadNetblockHistory(t, cfg.StatePath).Subnets[kept]; !ok {
		t.Error("prune dropped a range marker inside the configured 720h window")
	}
}

// historyAbsent reads the netblock history as missing, so it loads empty,
// while its path is a directory a save cannot replace.
type historyAbsent struct {
	OS
	path string
}

func (h historyAbsent) ReadFile(path string) ([]byte, error) {
	if path == h.path {
		return nil, os.ErrNotExist
	}
	return h.OS.ReadFile(path)
}

// An applied range raises its auto_block finding even when the subnet
// history cannot be read or saved, and the queue health counts the
// failure. A replay of the block raises nothing more, while the history
// is broken or after it is repaired, and the repaired history records it.
func TestAdmissionRangeFindingSurvivesHistoryFailure(t *testing.T) {
	for _, broken := range []string{"unreadable", "unwritable"} {
		t.Run(broken, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			path := filepath.Join(cfg.StatePath, netblockHistoryFile)
			if err := os.MkdirAll(filepath.Join(path, "occupied"), 0o700); err != nil {
				t.Fatal(err)
			}
			previous := osFS
			t.Cleanup(func() { osFS = previous })
			if broken == "unwritable" {
				osFS = historyAbsent{OS: previous, path: path}
			}
			now := time.Now()
			block := AdmissionBlock{CIDR: "198.51.100.0/24", ActionID: "act_range", Reason: "spray", Check: "mail_subnet_spray",
				FindingID: "0123456789abcdef", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}
			before := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal
			findings := RecordAdmissionBlocks(cfg, []AdmissionBlock{block})
			if len(findings) != 1 || findings[0].Check != "auto_block" || findings[0].Severity != alert.Critical ||
				!strings.HasPrefix(findings[0].Message, "AUTO-BLOCK-SUBNET: 198.51.100.0/24 blocked") {
				t.Fatalf("findings = %+v, want the range's auto_block finding", findings)
			}
			if got := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal; got != before+1 {
				t.Errorf("drops %d, want %d", got, before+1)
			}
			if again := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(again) != 0 {
				t.Fatalf("replay with the history broken raised %+v", again)
			}
			osFS = previous
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
			if again := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(again) != 0 {
				t.Fatalf("replay after the repair raised %+v", again)
			}
			history, err := loadNetblockHistory(cfg.StatePath)
			if err != nil || !history.Subnets[block.CIDR].Equal(block.BlockedAt) {
				t.Fatalf("repaired history %+v, %v; want the range recorded", history, err)
			}
		})
	}
}

func TestAdmissionRangeReplayAfterRestartWithBrokenHistory(t *testing.T) {
	for _, breakAt := range []string{"before first delivery", "before replay"} {
		t.Run(breakAt, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			previous := store.Global()
			open := func() *store.DB {
				db, err := store.Open(cfg.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				store.SetGlobal(db)
				return db
			}
			db := open()
			t.Cleanup(func() { store.SetGlobal(previous); _ = db.Close() })
			history := filepath.Join(cfg.StatePath, netblockHistoryFile)
			if breakAt == "before first delivery" {
				if err := os.WriteFile(history, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now()
			block := AdmissionBlock{CIDR: "198.51.100.0/24", ActionID: "act_range", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}
			if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(got) != 1 || got[0].Severity != alert.Critical {
				t.Fatalf("first delivery = %+v, want one Critical finding", got)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			clear(raisedRanges)
			db = open()
			if breakAt == "before replay" {
				if err := os.WriteFile(history, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(got) != 0 {
				t.Errorf("replay raised %+v", got)
			}
			block.ActionID = "act_reapplied"
			if got := RecordAdmissionBlocks(cfg, []AdmissionBlock{block}); len(got) != 1 {
				t.Errorf("new action on the same prefix raised %+v", got)
			}
		})
	}
}

func TestDistinctAppliedRangesSurviveBatchDeduplication(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	withFreshStore(t)
	now := time.Now()
	first := AdmissionBlock{CIDR: "198.51.100.0/24", ActionID: "act_first", BlockedAt: now, ExpiresAt: now.Add(time.Hour)}
	second := first
	second.ActionID = "act_second"
	batch := RecordAdmissionBlocks(cfg, []AdmissionBlock{first, first, second})
	if len(batch) != 2 || len(alert.Deduplicate(batch)) != 2 {
		t.Fatalf("dispatch would publish %d distinct findings from %d, want both applied actions", len(alert.Deduplicate(batch)), len(batch))
	}
}

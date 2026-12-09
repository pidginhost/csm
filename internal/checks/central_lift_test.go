package checks

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// liftEngine keeps firewall rows in memory. A block of a blocked address is
// a no-op, as in the real engine, and a lift compares the whole row.
type liftEngine struct {
	mu       sync.Mutex
	rows     map[string]firewall.BlockedEntry
	unblocks []string
	lifts    []string
	liftErr  error
}

func newLiftEngine() *liftEngine {
	return &liftEngine{rows: make(map[string]firewall.BlockedEntry)}
}

func (e *liftEngine) BlockIP(ip, reason string, ttl time.Duration) error {
	_, err := e.BlockIPOutcome(ip, reason, ttl)
	return err
}

func (e *liftEngine) BlockIPOutcome(ip, reason string, ttl time.Duration) (firewall.BlockOutcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.rows[ip]; ok {
		return firewall.BlockOutcomeNoop, nil
	}
	now := time.Now()
	e.rows[ip] = firewall.BlockedEntry{IP: ip, Reason: reason, BlockedAt: now, ExpiresAt: now.Add(ttl), Automatic: true}
	return firewall.BlockOutcomeLive, nil
}

func (e *liftEngine) UnblockIP(ip string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.unblocks = append(e.unblocks, ip)
	delete(e.rows, ip)
	return nil
}

func (e *liftEngine) IsBlocked(ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.rows[ip]
	return ok
}

func (e *liftEngine) BlockedEntries() ([]firewall.BlockedEntry, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Collect(maps.Values(e.rows)), nil
}

func (e *liftEngine) LiftBlockIfUnchanged(expected firewall.BlockedEntry, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lifts = append(e.lifts, reason)
	if e.liftErr != nil {
		return e.liftErr
	}
	cur, ok := e.rows[expected.IP]
	if !ok || !firewall.SameBlockedEntry(cur, expected) {
		return firewall.ErrBlockChanged
	}
	delete(e.rows, expected.IP)
	return nil
}

func (e *liftEngine) row(ip string) (firewall.BlockedEntry, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.rows[ip]
	return r, ok
}

type stubLifter struct {
	beforeReturn func()
	mu           sync.Mutex
	asked        []string
	ok           bool
	err          error
}

func (s *stubLifter) LiftCentral(target admission.Target) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addr, _ := target.Addr()
	s.asked = append(s.asked, addr.String())
	if s.beforeReturn != nil {
		s.beforeReturn()
	}
	return s.ok, s.err
}

func setCentralLifter(t *testing.T, l CentralLifter) {
	t.Helper()
	SetCentralLifter(l)
	t.Cleanup(func() { SetCentralLifter(nil) })
}

func liftSetup(t *testing.T) (*config.Config, *liftEngine, *challenge.IPList) {
	t.Helper()
	cfg := newAutoBlockTestConfig(t)
	setAutoResponseLive(cfg)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 3
	e := newLiftEngine()
	swapBlocker(t, e)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	list := challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	old := GetChallengeIPList()
	SetChallengeIPList(list)
	t.Cleanup(func() { SetChallengeIPList(old) })
	setCentralLifter(t, nil)
	return cfg, e, list
}

func timeoutBlockRequest(ip string) ApplyBlockRequest {
	req := centralBlockRequest(ip)
	req.Entry, req.Source, req.EngineReason, req.Reason = admission.EntryChallengeTimeout, BlockSourceChallenge, "CSM challenge-timeout: wp brute", "challenge timeout"
	return req
}

func trackerHas(t *testing.T, cfg *config.Config, ip string) bool {
	t.Helper()
	state, err := readBlockState(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(state.IPs, func(r blockedIP) bool { return r.IP == ip })
}

func threatHas(ip string) bool {
	_, ok := GetThreatDB().Lookup(ip)
	return ok
}

func claimed(cfg *config.Config, ip string) bool {
	_, ok := loadCentralBlocks(cfg.StatePath).IPs[ip]
	return ok
}

func liftOf(t *testing.T, cfg *config.Config, ip string) CentralLiftResult {
	t.Helper()
	res, err := LiftCentral(cfg, ip, "withdrawn")
	if err != nil {
		t.Fatalf("lift of %s: %v", ip, err)
	}
	return res
}

// wantKept checks that a lift left the local block of ip standing.
func wantKept(t *testing.T, cfg *config.Config, e *liftEngine, ip string, res CentralLiftResult) {
	t.Helper()
	if res.Block || res.Challenge {
		t.Fatalf("lift = %+v, want nothing removed", res)
	}
	if _, ok := e.row(ip); !ok || len(e.lifts) != 0 || !trackerHas(t, cfg, ip) {
		t.Fatalf("local block of %s changed: lifts %v", ip, e.lifts)
	}
}

func TestLiftCentralKeepsLocalBlockPlacedBefore(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "203.0.113.80"
	if res, err := ApplyBlock(cfg, timeoutBlockRequest(ip)); err != nil || res.Outcome != firewall.BlockOutcomeLive {
		t.Fatalf("local block: outcome=%q err=%v", res.Outcome, err)
	}
	if res, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil || res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("central request: outcome=%q err=%v", res.Outcome, err)
	}
	wantKept(t, cfg, e, ip, liftOf(t, cfg, ip))
}

func TestLiftCentralKeepsLocalBlockPlacedWith(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "203.0.113.81"
	centralBlockOf(t, cfg, ip)
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	wantKept(t, cfg, e, ip, liftOf(t, cfg, ip))
}

func TestLiftCentralKeepsLocalBlockPlacedAfter(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "203.0.113.82"
	centralBlockOf(t, cfg, ip)
	if res, err := ApplyBlock(cfg, timeoutBlockRequest(ip)); err != nil || res.Outcome != firewall.BlockOutcomeNoop {
		t.Fatalf("timeout over the central block: outcome=%q err=%v", res.Outcome, err)
	}
	wantKept(t, cfg, e, ip, liftOf(t, cfg, ip))
}

// A local claim interrupted between its strike and its tracker write still
// owns the block: its replay finishes the claim, so the lift keeps it.
func TestLiftCentralKeepsAnInterruptedLocalClaim(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "203.0.113.88"
	centralBlockOf(t, cfg, ip)
	row, _ := e.row(ip)
	claims := loadCentralBlocks(cfg.StatePath)
	c := claims.IPs[ip]
	c.Local = &localBlockClaim{At: time.Now(), EngineStart: row.BlockedAt}
	claims.put(ip, c)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	res := liftOf(t, cfg, ip)
	if res != (CentralLiftResult{Local: true}) {
		t.Fatalf("lift = %+v, want the local claim to keep the block", res)
	}
	wantKept(t, cfg, e, ip, res)
	if !claimed(cfg, ip) {
		t.Fatal("the interrupted claim was dropped before its replay")
	}
}

// A lift removes everything central intelligence alone placed, without
// the operator release path, and records one action.
func TestLiftCentralRemovesCentralOnlyBlockAndChallenge(t *testing.T) {
	cfg, e, list := liftSetup(t)
	sink := withActionSink(t)
	const ip = "203.0.113.83"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	if !trackerHas(t, cfg, ip) || !threatHas(ip) {
		t.Fatal("the central block left no tracker or threat row")
	}
	sink.records = nil
	if res := liftOf(t, cfg, ip); res != (CentralLiftResult{Block: true, Challenge: true}) {
		t.Fatalf("lift = %+v", res)
	}
	if _, ok := e.row(ip); ok || !reflect.DeepEqual(e.lifts, []string{"central lift: withdrawn"}) || len(e.unblocks) != 0 {
		t.Fatalf("firewall: lifts %v, unblocks %v", e.lifts, e.unblocks)
	}
	if trackerHas(t, cfg, ip) || threatHas(ip) || claimed(cfg, ip) || list.Contains(ip) {
		t.Fatal("the lift left a tracker row, threat row, claim or challenge")
	}
	if len(sink.records) != 1 {
		t.Fatalf("action records = %+v, want one", sink.records)
	}
	r := sink.records[0]
	if r.Op != "respond.block_ip" || r.Action != "central_lift" || r.Target != ip || r.Reason != "withdrawn" || r.Actor != actionlog.Daemon {
		t.Fatalf("action record = %+v", r)
	}
	if res := liftOf(t, cfg, ip); res != (CentralLiftResult{}) || len(sink.records) != 1 {
		t.Fatalf("second lift = %+v, records %d", res, len(sink.records))
	}
}

// An operator replaced the central row: the lift leaves the operator's row
// and forgets the claim, which no longer names it.
func TestLiftCentralLeavesOperatorReplacedRow(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	sink := withActionSink(t)
	const ip = "203.0.113.84"
	centralBlockOf(t, cfg, ip)
	operator := firewall.BlockedEntry{IP: ip, Reason: "operator block", BlockedAt: time.Now()}
	e.mu.Lock()
	e.rows[ip] = operator
	e.mu.Unlock()
	sink.records = nil
	if res := liftOf(t, cfg, ip); res != (CentralLiftResult{}) {
		t.Fatalf("lift = %+v", res)
	}
	if r, ok := e.row(ip); !ok || !firewall.SameBlockedEntry(r, operator) || len(e.unblocks) != 0 {
		t.Fatalf("operator row = %+v %v, unblocks %v", r, ok, e.unblocks)
	}
	if claimed(cfg, ip) || len(sink.records) != 0 {
		t.Fatalf("claim kept or action recorded: %+v", sink.records)
	}
}

// A firewall that cannot lift now keeps the claim and the rows for a retry.
func TestLiftCentralKeepsTheClaimWhileTheFirewallWaits(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "203.0.113.85"
	centralBlockOf(t, cfg, ip)
	e.liftErr = firewall.ErrConfirmPending
	if res, err := LiftCentral(cfg, ip, "withdrawn"); !errors.Is(err, firewall.ErrConfirmPending) || res.Block {
		t.Fatalf("lift = %+v %v", res, err)
	}
	if _, ok := e.row(ip); !ok || !claimed(cfg, ip) || !trackerHas(t, cfg, ip) {
		t.Fatal("a refused lift changed the block")
	}
}

// Admission applied the block: the admission owner decides and removes
// the firewall row; checks keeps its own records in step.
func TestLiftCentralSendsAdmissionClaimsToTheLifter(t *testing.T) {
	failure := errors.New("owner unavailable")
	cases := []struct {
		name   string
		lifter *stubLifter
		want   CentralLiftResult
		err    error
		gone   bool
	}{
		{"lifted", &stubLifter{ok: true}, CentralLiftResult{Block: true}, nil, true},
		{"local claim", &stubLifter{}, CentralLiftResult{Local: true}, nil, false},
		{"owner error", &stubLifter{err: failure}, CentralLiftResult{}, failure, false},
		{"unwired", nil, CentralLiftResult{}, errNoCentralLifter, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, e, _ := liftSetup(t)
			const ip = "203.0.113.86"
			at := time.Now().Truncate(time.Second)
			RecordAdmissionBlocks(cfg, []AdmissionBlock{{ActionID: "act_" + strings.Repeat("a", 32), IP: ip, Reason: "CSM central: listed", CentralOnly: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}})
			if err := GetThreatDB().AddTemporaryUntil(ip, "CSM central: listed", at.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if !claimed(cfg, ip) || !trackerHas(t, cfg, ip) {
				t.Fatal("no admission claim to lift")
			}
			if tc.lifter != nil {
				setCentralLifter(t, tc.lifter)
			}
			res, err := LiftCentral(cfg, ip, "withdrawn")
			if res != tc.want || !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
				t.Fatalf("lift = %+v %v, want %+v %v", res, err, tc.want, tc.err)
			}
			if tc.lifter != nil && !reflect.DeepEqual(tc.lifter.asked, []string{ip}) {
				t.Fatalf("lifter asked %v", tc.lifter.asked)
			}
			if trackerHas(t, cfg, ip) == tc.gone || threatHas(ip) == tc.gone {
				t.Fatalf("tracker %v, threat %v, want gone=%v", trackerHas(t, cfg, ip), threatHas(ip), tc.gone)
			}
			if wantClaim := tc.err != nil; claimed(cfg, ip) != wantClaim {
				t.Fatalf("claim kept = %v, want %v", claimed(cfg, ip), wantClaim)
			}
			if len(e.lifts) != 0 || len(e.unblocks) != 0 {
				t.Fatalf("checks touched an admission row: lifts %v, unblocks %v", e.lifts, e.unblocks)
			}
		})
	}
}

// A local detection racing a lift never ends unblocked: either it claims
// the block first, or it blocks afresh after the lift.
func TestLiftCentralRacesLocalClaim(t *testing.T) {
	cfg, _, _ := liftSetup(t)
	const ip = "203.0.113.87"
	for round := range 200 {
		cfg.StatePath = t.TempDir()
		e := newLiftEngine()
		SetIPBlocker(e)
		if res, err := ApplyBlock(cfg, centralBlockRequest(ip)); err != nil || res.Outcome != firewall.BlockOutcomeLive {
			t.Fatalf("round %d: central block: outcome=%q err=%v", round, res.Outcome, err)
		}
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := LiftCentral(cfg, ip, "withdrawn")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := ApplyBlock(cfg, timeoutBlockRequest(ip))
			errs <- err
		}()
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if !e.IsBlocked(ip) {
			t.Fatalf("round %d: the local block was lost", round)
		}
	}
}

func TestCentralClaimsListsCentralOnly(t *testing.T) {
	cfg, _, list := liftSetup(t)
	centralBlockOf(t, cfg, "203.0.113.91")
	list.AddCentral("203.0.113.91", "central-intel", time.Hour)
	if _, err := ApplyBlock(cfg, timeoutBlockRequest("203.0.113.92")); err != nil {
		t.Fatal(err)
	}
	centralBlockOf(t, cfg, "203.0.113.93")
	if _, err := ApplyBlock(cfg, timeoutBlockRequest("203.0.113.93")); err != nil {
		t.Fatal(err)
	}
	list.AddCentral("203.0.113.94", "central-intel", time.Hour)
	list.Add("203.0.113.95", "local", time.Hour)
	got, err := CentralClaims(cfg)
	if want := []string{"203.0.113.91", "203.0.113.94"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("central claims = %v %v, want %v", got, err, want)
	}
}

func TestCentralLiftFailureKeepsChallengeAndCountsLoss(t *testing.T) {
	cfg, e, list := liftSetup(t)
	const ip = "2001:db8::17"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	sink := withActionSink(t)
	e.liftErr = firewall.ErrConfirmPending
	before := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal
	res, err := LiftCentral(cfg, "2001:0db8:0:0:0:0:0:17", "withdrawn")
	if !errors.Is(err, e.liftErr) || res != (CentralLiftResult{}) || !list.CentralOnly(ip) || len(sink.records) != 0 {
		t.Errorf("refused lift = %+v, %v, challenge %v, records %v", res, err, list.CentralOnly(ip), sink.records)
	}
	if got := AutoBlockQueueStatuses(time.Now())["active"].DroppedTotal; got != before+1 {
		t.Errorf("failed work lost = %d, want %d", got, before+1)
	}
	e.liftErr = nil
	if got := liftOf(t, cfg, "2001:0db8:0:0:0:0:0:17"); got != (CentralLiftResult{Block: true, Challenge: true}) || len(sink.records) != 1 {
		t.Errorf("retry = %+v, records %v", got, sink.records)
	}
}

func TestCentralLiftPreservesOperatorThreat(t *testing.T) {
	withTestThreatStore(t)
	cfg, _, _ := liftSetup(t)
	const ip = "192.0.2.86"
	centralBlockOf(t, cfg, ip)
	GetThreatDB().AddOperatorTemporary(ip, testCentralReason, 48*time.Hour)
	before, ok := store.Global().GetPermanentBlock(ip)
	if !ok || before.Source != store.ThreatSourceOperator {
		t.Fatal("missing operator threat")
	}
	if res := liftOf(t, cfg, ip); !res.Block {
		t.Fatal("central firewall row stayed")
	}
	after, ok := store.Global().GetPermanentBlock(ip)
	match, live := GetThreatDB().LookupMatch(ip)
	if !ok || before != after || !live || !match.ExpiresAt.Equal(before.ExpiresAt) {
		t.Errorf("operator evidence changed: stored %+v, memory %+v", after, match)
	}
}

func TestCentralClaimsSavesPrunedClaims(t *testing.T) {
	cfg, _, list := liftSetup(t)
	const ip = "192.0.2.87"
	centralBlockOf(t, cfg, ip)
	if err := writeBlockState(cfg.StatePath, &blockState{}); err != nil {
		t.Fatal(err)
	}
	list.AddCentral("2001:db8::1", "central-intel", time.Hour)
	got, err := CentralClaims(cfg)
	if err != nil || !slices.Equal(got, []string{"2001:db8::1"}) || claimed(cfg, ip) {
		t.Fatalf("listed %v, err %v, stale claim %v", got, err, claimed(cfg, ip))
	}
}

func TestCentralLiftUnreadableTracker(t *testing.T) {
	cfg, e, list := liftSetup(t)
	const ip = "192.0.2.88"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	if err := os.WriteFile(filepath.Join(cfg.StatePath, blockStateFile), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := CentralClaims(cfg); err == nil || len(got) != 0 {
		t.Errorf("incomplete inventory = %v, %v", got, err)
	}
	if res, err := LiftCentral(cfg, ip, "withdrawn"); err == nil || res != (CentralLiftResult{}) || !list.CentralOnly(ip) || !e.IsBlocked(ip) || !claimed(cfg, ip) {
		t.Errorf("unreadable tracker: lift = %+v %v", res, err)
	}
}

func TestCentralLiftObserveMode(t *testing.T) {
	cfg, e, list := liftSetup(t)
	const ip = "192.0.2.89"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	cfg.Mode = config.ModeObserve
	res, err := LiftCentral(cfg, ip, "withdrawn")
	if err == nil || res != (CentralLiftResult{}) || !list.CentralOnly(ip) || !e.IsBlocked(ip) || !claimed(cfg, ip) {
		t.Fatalf("observe mode: lift = %+v %v", res, err)
	}
}

func TestCentralLiftRetriesTrackerCleanup(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "192.0.2.90"
	centralBlockOf(t, cfg, ip)
	sink := withActionSink(t)
	persist := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = persist })
	fail := errors.New("tracker write failed")
	persistAutoBlockState = func(string, *blockState) error { return fail }
	if res, err := LiftCentral(cfg, ip, "withdrawn"); !errors.Is(err, fail) || !res.Block || e.IsBlocked(ip) {
		t.Fatalf("first lift = %+v, %v", res, err)
	}
	persistAutoBlockState = persist
	if res := liftOf(t, cfg, ip); res.Block || trackerHas(t, cfg, ip) || len(sink.records) != 1 || len(e.lifts) != 1 {
		t.Fatalf("retry = %+v, tracker %v, logs %d, firewall lifts %d", res, trackerHas(t, cfg, ip), len(sink.records), len(e.lifts))
	}
}

func TestCentralLiftLeavesOlderTrackerEvidence(t *testing.T) {
	cfg, _, _ := liftSetup(t)
	const ip = "192.0.2.91"
	centralBlockOf(t, cfg, ip)
	state, err := readBlockState(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	older := blockedIP{IP: ip, Reason: "local", BlockedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour)}
	state.IPs = append(state.IPs, older)
	if err = writeBlockState(cfg.StatePath, state); err != nil {
		t.Fatal(err)
	}
	if res := liftOf(t, cfg, ip); !res.Block {
		t.Fatal("central block stayed")
	}
	state, err = readBlockState(cfg.StatePath)
	if err != nil || len(state.IPs) != 1 || state.IPs[0].Reason != older.Reason {
		t.Fatalf("remaining tracker = %+v, %v", state, err)
	}
}

func TestCentralLiftRefusesUnwritableClaimFile(t *testing.T) {
	cfg, e, list := liftSetup(t)
	const ip = "192.0.2.92"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	// AtomicWriteJSON must retire a legacy temp file before starting a write.
	tmp := filepath.Join(cfg.StatePath, centralBlocksFile+".tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	res, err := LiftCentral(cfg, ip, "withdrawn")
	if err == nil || res != (CentralLiftResult{}) || !e.IsBlocked(ip) || !trackerHas(t, cfg, ip) || !claimed(cfg, ip) || !threatHas(ip) || !list.CentralOnly(ip) {
		t.Fatalf("unwritable claim file: lift %+v, %v", res, err)
	}
}

func TestCentralLiftRejectsUnreadableOwnership(t *testing.T) {
	cfg, e, list := liftSetup(t)
	const ip = "192.0.2.93"
	centralBlockOf(t, cfg, ip)
	list.AddCentral(ip, "central-intel", time.Hour)
	for _, data := range []string{"{", "null", `{"ips":null}`} {
		if err := os.WriteFile(filepath.Join(cfg.StatePath, centralBlocksFile), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := CentralClaims(cfg); err == nil || len(got) != 0 {
			t.Errorf("incomplete inventory for %s = %v, %v", data, got, err)
		}
		if res, err := LiftCentral(cfg, ip, "withdrawn"); err == nil || res != (CentralLiftResult{}) || !e.IsBlocked(ip) || !list.CentralOnly(ip) {
			t.Fatalf("invalid ownership %s: lift = %+v, %v", data, res, err)
		}
	}

}

func TestCentralLiftAfterOperatorUnblock(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "192.0.2.94"
	centralBlockOf(t, cfg, ip)
	if err := e.UnblockIP(ip); err != nil {
		t.Fatal(err)
	}
	sink := withActionSink(t)
	if got := liftOf(t, cfg, ip); got != (CentralLiftResult{}) || e.IsBlocked(ip) || len(e.lifts) != 0 || len(sink.records) != 0 || claimed(cfg, ip) {
		t.Fatalf("lift after operator unblock = %+v, lifts %v, actions %d", got, e.lifts, len(sink.records))
	}
}

func TestCentralLiftRetiresRealBlockDuringDryRun(t *testing.T) {
	cfg, e, _ := liftSetup(t)
	const ip = "192.0.2.95"
	centralBlockOf(t, cfg, ip)
	dry := true
	cfg.AutoResponse.DryRun = &dry
	if got := liftOf(t, cfg, ip); got != (CentralLiftResult{Block: true}) || e.IsBlocked(ip) || claimed(cfg, ip) {
		t.Fatalf("lift of prior live block = %+v", got)
	}
}

func TestCentralLiftKeepsLongerAutomaticEvidence(t *testing.T) {
	for _, path := range []string{"legacy", "admission"} {
		t.Run(path, func(t *testing.T) {
			withTestThreatStore(t)
			cfg, _, _ := liftSetup(t)
			const ip = "192.0.2.96"
			tdb := GetThreatDB()
			tdb.AddTemporary(ip, testCentralReason, 48*time.Hour)
			before, ok := tdb.LookupMatch(ip)
			if !ok {
				t.Fatal("missing longer evidence")
			}
			if path == "legacy" {
				centralBlockOf(t, cfg, ip)
			} else {
				at := time.Now()
				RecordAdmissionBlocks(cfg, []AdmissionBlock{{IP: ip, Reason: testCentralReason, ActionID: "act_" + strings.Repeat("a", 32), CentralOnly: true, BlockedAt: at, ExpiresAt: at.Add(time.Hour)}})
				if err := tdb.AddTemporaryUntil(ip, testCentralReason, at.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				setCentralLifter(t, &stubLifter{ok: true})
			}
			if !liftOf(t, cfg, ip).Block {
				t.Fatal("central block stayed")
			}
			got, ok := tdb.LookupMatch(ip)
			stored, found := store.Global().GetPermanentBlock(ip)
			if !ok || got != before || !found || !stored.ExpiresAt.Equal(before.ExpiresAt) {
				t.Fatalf("longer evidence lost: memory %+v, disk %+v", got, stored)
			}
		})
	}
}

func TestCentralLiftRetriesOnlyMatchingThreatAndTracker(t *testing.T) {
	cfg, _, _ := liftSetup(t)
	dir := t.TempDir()
	db, openErr := store.Open(dir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(prev); _ = db.Close() })
	const ip = "2001:db8::97"
	at := time.Now()
	expiry := at.Add(time.Hour)
	RecordAdmissionBlocks(cfg, []AdmissionBlock{{IP: ip, ActionID: "act_" + strings.Repeat("a", 32), Reason: testCentralReason, BlockedAt: at, ExpiresAt: expiry, CentralOnly: true}})
	tdb := GetThreatDB()
	if err := tdb.AddTemporaryUntil(ip, testCentralReason, expiry); err != nil {
		t.Fatal(err)
	}
	lifter := &stubLifter{ok: true, beforeReturn: func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}}
	setCentralLifter(t, lifter)
	sink := withActionSink(t)
	if got, err := LiftCentral(cfg, ip, "withdrawn"); err == nil || !got.Block || !trackerHas(t, cfg, ip) || !threatHas(ip) {
		t.Fatalf("store failure: lift = %+v, %v", got, err)
	}
	if got, err := CentralClaims(cfg); err != nil || !slices.Equal(got, []string{ip}) {
		t.Fatalf("pending cleanup = %v, %v", got, err)
	}
	reopened, openErr := store.Open(dir)
	if openErr != nil {
		t.Fatal(openErr)
	}
	db = reopened
	store.SetGlobal(db)
	newAt := at.Add(time.Minute)
	newExpiry := expiry.Add(time.Minute)
	RecordAdmissionBlocks(cfg, []AdmissionBlock{{IP: ip, Reason: "local evidence", BlockedAt: newAt, ExpiresAt: newExpiry}})
	if err := tdb.AddTemporaryUntil(ip, testCentralReason, newExpiry); err != nil {
		t.Fatal(err)
	}
	if got := liftOf(t, cfg, ip); got != (CentralLiftResult{}) || len(lifter.asked) != 1 {
		t.Fatalf("replayed lift = %+v, requests %v", got, lifter.asked)
	}
	if len(sink.records) != 1 {
		t.Fatalf("actions = %v", sink.records)
	}
	rows, err := readBlockState(cfg.StatePath)
	if err != nil || len(rows.IPs) != 1 || !rows.IPs[0].BlockedAt.Equal(newAt) {
		t.Fatalf("tracker = %+v, %v", rows, err)
	}
	stored, found := db.GetPermanentBlock(ip)
	match, live := tdb.LookupMatch(ip)
	if !found || !live || !stored.ExpiresAt.Equal(newExpiry) || !match.ExpiresAt.Equal(newExpiry) {
		t.Fatalf("replacement threat changed: %+v, %+v", stored, match)
	}
}

func TestCentralLiftReadsOlderLegacyThreatDeadline(t *testing.T) {
	withTestThreatStore(t)
	cfg, _, _ := liftSetup(t)
	const ip = "192.0.2.98"
	centralBlockOf(t, cfg, ip)
	claims := loadCentralBlocks(cfg.StatePath)
	c := claims.IPs[ip]
	c.ThreatExpiry = nil
	claims.put(ip, c)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	// A restart publishes the durable threat under the blocklist label.
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	GetThreatDB().loadPermanentBlocklist()
	if got := liftOf(t, cfg, ip); !got.Block || threatHas(ip) {
		t.Fatalf("legacy lift = %+v, memory threat %v", got, threatHas(ip))
	}
	if _, found := store.Global().GetPermanentBlock(ip); found {
		t.Fatal("old automatic evidence survived the lift")
	}
}

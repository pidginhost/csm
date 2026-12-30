package checks

import (
	"errors"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// setCustomerStanding gives the listed addresses customer standing.
func setCustomerStanding(t *testing.T, ips ...string) {
	t.Helper()
	prev := customerStanding.Load()
	SetCustomerStanding(func(ip string) bool { return slices.Contains(ips, ip) })
	t.Cleanup(func() { customerStanding.Store(prev) })
}

func TestPermBlockLargeIntervalRetainsStrikes(t *testing.T) {
	const ip = "198.51.100.63"
	dir := t.TempDir()
	at := time.Now()
	for i := 1; i <= 2; i++ {
		tracker, due, err := recordPermBlockStrike(dir, ip, 2, math.MaxInt64, at, false)
		if err != nil || len(tracker.IPs[ip]) != i || due != (i == 2) {
			t.Fatalf("strike %d: tracker %+v, due %v, error %v", i, tracker, due, err)
		}
		at = at.Add(time.Hour)
	}
}

type standingChangeBlocker struct {
	*engineLikeBlocker
	change func()
}

func (b *standingChangeBlocker) BlockIPOutcome(ip, reason string, ttl time.Duration) (firewall.BlockOutcome, error) {
	b.change()
	return b.engineLikeBlocker.BlockIPOutcome(ip, reason, ttl)
}

func TestCustomerStrikeKeepsLengthDuringApply(t *testing.T) {
	const ip = "203.0.113.61"
	cfg, engine := repeatOffender(t, ip)
	setCustomerStanding(t, ip)
	SetIPBlocker(&standingChangeBlocker{engine, func() { setCustomerStanding(t) }})
	res, err := ApplyBlock(cfg, ApplyBlockRequest{IP: ip, TTL: admission.LongLifetime, Source: BlockSourceIncident, Entry: admission.EntryIncident})
	if err != nil || res.Outcome != firewall.BlockOutcomeLive {
		t.Fatalf("outcome = %v, error = %v", res.Outcome, err)
	}
	if len(engine.tempCalls) != 1 || engine.tempCalls[0].timeout != time.Hour || len(engine.promotions) != 0 {
		t.Fatalf("ordinary blocks = %+v, promotions = %+v, want one ordinary block", engine.tempCalls, engine.promotions)
	}
	if got := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); got != 2 {
		t.Fatalf("strikes = %d, want 2", got)
	}
}

func TestCentralClaimKeepsStandingAcrossRepeatedRecovery(t *testing.T) {
	const ip = "203.0.113.67"
	cfg, b := claimSetup(t)
	centralBlockOf(t, cfg, ip)
	cfg.AutoResponse.PermBlockCount = 2
	at := autoBlockNow()
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {at.Add(-time.Hour)}}})
	// A claim made before the login still needs its strike recorded.
	claims := loadCentralBlocks(cfg.StatePath)
	c := claims.IPs[ip]
	c.Local = &localBlockClaim{At: at}
	claims.put(ip, c)
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		t.Fatal(err)
	}
	setCustomerStanding(t, ip)
	write := persistAutoBlockState
	t.Cleanup(func() { persistAutoBlockState = write })
	persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
	AutoBlockIPs(cfg, nil)
	persistAutoBlockState = write
	if got := len(loadPermBlockTracker(cfg.StatePath).IPs[ip]); got != 2 || len(b.promoted) != 0 {
		t.Fatalf("first recovery: %d strikes, promotions %+v", got, b.promoted)
	}
	setCustomerStanding(t)
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 2)
	if len(b.promoted) != 0 {
		t.Fatalf("second recovery promoted the customer's strike: %+v", b.promoted)
	}
}

// A direct request can wait for evidence, or come from a ladder that
// predates a reload. The hand-off and the local writer must agree.
func TestCustomerBlockLifetimeAtApply(t *testing.T) {
	const ip = "203.0.113.63"
	for _, entry := range []admission.Entry{admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryCentral, admission.EntryChallengeTimeout} {
		t.Run(entry.String(), func(t *testing.T) {
			cfg := pendingTestConfig(t)
			setCustomerStanding(t, ip)
			b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}
			applyBlockTestSetup(t, b)
			a := withAdmission(t)
			req := ApplyBlockRequest{IP: ip, TTL: 24 * time.Hour, Entry: entry, Source: BlockSourceIncident}
			switch entry {
			case admission.EntryCentral:
				req.Source = BlockSourceCentral
			case admission.EntryChallengeTimeout:
				req.Source = BlockSourceChallenge
			}
			res, err := ApplyBlock(cfg, req)
			if err != nil || res.Outcome != firewall.BlockOutcomeLive {
				t.Fatalf("outcome = %v, error = %v", res.Outcome, err)
			}
			if len(a.calls) != 1 || a.calls[0].ttl != time.Hour {
				t.Errorf("admission hand-off = %+v, want 1h", a.calls)
			}
			if len(b.calls) != 1 || b.calls[0].timeout != time.Hour {
				t.Errorf("block calls = %+v, want 1h", b.calls)
			}
			wantCustomerExpiry(t, cfg, ip)
		})
	}
}

func wantCustomerExpiry(t *testing.T, cfg *config.Config, ip string) {
	t.Helper()
	rows := loadBlockState(cfg.StatePath).IPs
	if len(rows) != 1 || rows[0].IP != ip || rows[0].ExpiresAt.Sub(rows[0].BlockedAt) != cfg.BlockExpiryDuration() {
		t.Errorf("tracker rows = %+v, want the ordinary block", rows)
	}
	if m, ok := GetThreatDB().LookupMatch(ip); !ok || !expiresNear(m.ExpiresAt, cfg.BlockExpiryDuration()) {
		t.Errorf("threat row = %+v, want the ordinary expiry", m)
	}
}

func TestCustomerSprayWaitingForFirewall(t *testing.T) {
	const ip = "192.0.2.86"
	for _, mode := range []string{"fresh", "queued", "durable retry"} {
		t.Run(mode, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			b := &scanAdmissionBlocker{}
			applyBlockTestSetup(t, b)
			f := loginSprayFinding(ip)
			f.Check = "mail_account_compromised"
			batch := []alert.Finding{f}
			var id string
			if mode != "fresh" {
				if mode == "queued" {
					SetIPBlocker(nil)
				} else {
					b.fail = errors.New("engine unavailable before admission")
				}
				AutoBlockIPs(cfg, batch)
				queued := loadBlockState(cfg.StatePath)
				if len(queued.Pending) != 1 || queued.Pending[0].TTL != loginSprayTTL {
					t.Fatalf("pending = %+v, want a spray retry", queued.Pending)
				}
				id = queued.Pending[0].ActionID
				SetIPBlocker(b)
				b.fail, b.requests, batch = nil, nil, nil
			}
			setCustomerStanding(t, ip)
			AutoBlockIPs(cfg, batch)
			if len(b.requests) != 1 || b.requests[0].TTL != time.Hour || (id != "" && b.requests[0].ID != id) {
				t.Fatalf("requests = %+v, want one ordinary lifetime", b.requests)
			}
			wantCustomerExpiry(t, cfg, ip)
		})
	}
}

type recordedSprayBlocker struct {
	scanAdmissionBlocker
	replays []firewall.ActionRequest
}

func (b *recordedSprayBlocker) ReplayBlockIPRequest(req firewall.ActionRequest) (bool, error) {
	b.replays = append(b.replays, req)
	return true, nil
}

func TestCustomerSprayRecoversExistingAction(t *testing.T) {
	const ip = "192.0.2.87"
	cfg := pendingTestConfig(t)
	b := &recordedSprayBlocker{}
	b.fail = firewall.ErrActionUnknown
	applyBlockTestSetup(t, b)
	AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding(ip)})
	setCustomerStanding(t, ip)
	b.fail = nil
	AutoBlockIPs(cfg, nil)
	if len(b.requests) != 1 || len(b.replays) != 1 || b.replays[0] != b.requests[0] {
		t.Fatalf("new actions = %+v, replays = %+v, want only the original action", b.requests, b.replays)
	}
	if state := loadBlockState(cfg.StatePath); len(state.Pending) != 0 || len(state.IPs) != 0 {
		t.Fatalf("replay queued or renewed the block: %+v", state)
	}
}

type loginDuringBudget struct {
	scanAdmissionBlocker
	login func()
}

func (b *loginDuringBudget) FirewallScanBudget(string) (int, error) {
	b.login()
	return 0, nil
}

func TestCustomerSprayKeepsWritableLogSeparate(t *testing.T) {
	const ip = "192.0.2.92"
	cfg := pendingTestConfig(t)
	b := &scanAdmissionBlocker{}
	applyBlockTestSetup(t, b)
	setCustomerStanding(t, ip)
	f := loginSprayFinding(ip)
	f.SprayBreadthOnly = true
	f.Observation.Producer = string(checkpolicy.ProducerMailLog)
	batch := []alert.Finding{f}
	actions := AutoBlockIPs(cfg, batch)
	if len(b.requests) != 0 || len(actions) != 0 || batch[0].Check != f.Check || batch[0].Severity != f.Severity || batch[0].Message != f.Message {
		t.Fatalf("writable log used trusted standing: batch = %+v, actions = %+v, requests = %+v", batch, actions, b.requests)
	}
}

func TestCustomerLoginDuringSprayBudgetCheck(t *testing.T) {
	const ip = "192.0.2.89"
	cfg := pendingTestConfig(t)
	b := &loginDuringBudget{login: func() { setCustomerStanding(t, ip) }}
	applyBlockTestSetup(t, b)
	f := loginSprayFinding(ip)
	f.SprayBreadthOnly = true
	batch := []alert.Finding{f}
	actions := AutoBlockIPs(cfg, batch)
	if len(b.requests) != 0 || len(actions) != 0 || batch[0].Check != "mail_bruteforce_suspected" || batch[0].Severity != alert.High || BlockableFinding(cfg, batch[0]) {
		t.Fatalf("requests = %+v, batch = %+v, actions = %+v, want only an advisory", b.requests, batch, actions)
	}
	if s := loadBlockState(cfg.StatePath); len(s.IPs)+len(s.Pending)+s.LoginSprayBlocksThisHour != 0 {
		t.Fatalf("a declined spray left a block or a charge: %+v", s)
	}
}

// A retry with an action ID may never have reached the engine. A refusal
// of the old spray must not consume this cycle's independent evidence.
func TestCustomerSprayRetryAlongsideFastBlock(t *testing.T) {
	const ip = "192.0.2.90"
	cfg := pendingTestConfig(t)
	b := &scanAdmissionBlocker{fail: errors.New("engine unavailable before admission")}
	applyBlockTestSetup(t, b)
	f := loginSprayFinding(ip)
	f.SprayBreadthOnly = true
	AutoBlockIPs(cfg, []alert.Finding{f})
	if len(b.requests) != 1 || len(loadBlockState(cfg.StatePath).Pending) != 1 {
		t.Fatal("expected a pending spray attempt")
	}
	setCustomerStanding(t, ip)
	b.fail = nil
	fast := perIPMailFinding(ip)
	actions := AutoBlockIPs(cfg, []alert.Finding{fast})
	const advisory = "mail_bruteforce_suspected"
	if !containsFindingCheck(actions, advisory) || containsFindingCheck(latestPersistentFindings(actions), advisory) {
		t.Fatalf("the queue must report the advisory once without keeping it active: %+v", actions)
	}
	if len(b.requests) != 2 || b.requests[1].ID == b.requests[0].ID || b.requests[1].LoginSpray ||
		b.requests[1].FindingID != alert.FindingID(fast) || b.requests[1].TTL != cfg.BlockExpiryDuration() {
		t.Fatalf("requests = %+v, want the fresh ordinary block", b.requests)
	}
	if s := loadBlockState(cfg.StatePath); len(s.Pending) != 0 || s.LoginSprayBlocksThisHour != 1 {
		t.Fatalf("unexpected retries or spray charges: %+v", s)
	}
}

func TestCustomerSprayUsesConfiguredLength(t *testing.T) {
	const ip = "192.0.2.91"
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.BlockExpiry = "48h"
	b := &scanAdmissionBlocker{}
	applyBlockTestSetup(t, b)
	setCustomerStanding(t, ip)
	f := loginSprayFinding(ip)
	f.Check, f.BlockTTL = "mail_account_compromised", 24*time.Hour
	AutoBlockIPs(cfg, []alert.Finding{f})
	if len(b.requests) != 1 || b.requests[0].TTL != cfg.BlockExpiryDuration() {
		t.Fatalf("requests = %+v, want the configured ordinary duration", b.requests)
	}
}

func TestCustomerSprayRecoversAlreadyAdmittedBreadth(t *testing.T) {
	const ip = "192.0.2.88"
	cfg := pendingTestConfig(t)
	b := &recordedSprayBlocker{}
	b.fail = firewall.ErrActionUnknown
	applyBlockTestSetup(t, b)
	f := loginSprayFinding(ip)
	f.SprayBreadthOnly = true
	AutoBlockIPs(cfg, []alert.Finding{f})
	setCustomerStanding(t, ip)
	b.fail = nil
	actions := AutoBlockIPs(cfg, nil)
	if len(b.requests) != 1 || len(b.replays) != 1 || b.replays[0] != b.requests[0] || len(actions) != 0 {
		t.Fatalf("requests = %+v, replays = %+v, actions = %+v, want only recovery", b.requests, b.replays, actions)
	}
	if s := loadBlockState(cfg.StatePath); len(s.Pending) != 0 || s.LoginSprayBlocksThisHour != 1 {
		t.Fatalf("recovery lost the first charge or renewed the request: %+v", s)
	}
}

func TestDeferredCentralClaimKeepsCustomerDecision(t *testing.T) {
	const ip = "203.0.113.68"
	cfg, b := claimSetup(t)
	centralBlockOf(t, cfg, ip)
	cfg.AutoResponse.PermBlockCount = 2
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-time.Hour)}}})
	setCustomerStanding(t, ip)
	recoverRead := denyClaims(t)
	AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
	recoverRead()
	setCustomerStanding(t)
	AutoBlockIPs(cfg, nil)
	wantLocal(t, cfg, ip, 2)
	if len(b.promoted) != 0 {
		t.Fatalf("deferred claim lengthened an ordinary block: %+v", b.promoted)
	}
}

func TestCentralClaimLoginDuringRecovery(t *testing.T) {
	const ip = "203.0.113.69"
	for _, path := range []string{"during strike", "deferred twice", "already on disk"} {
		t.Run(path, func(t *testing.T) {
			cfg, b := claimSetup(t)
			centralBlockOf(t, cfg, ip)
			cfg.AutoResponse.PermBlockCount = 2
			savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-time.Hour)}}})
			setCustomerStanding(t)
			if path == "during strike" {
				claims := loadCentralBlocks(cfg.StatePath)
				row := loadBlockState(cfg.StatePath).IPs[0]
				// Stop before the tracker commit. Only the saved claim
				// and the strike will be available to the next scan.
				claims.settleLocalBlock(cfg, b, &row, claims.IPs[ip], nil, nil, func() { setCustomerStanding(t, ip) })
				if len(b.promoted) != 0 || !CustomerStanding(ip) || len(loadPermBlockTracker(cfg.StatePath).IPs[ip]) != 2 {
					t.Fatal("wanted a strike and a login before extension")
				}
			} else {
				if path == "already on disk" {
					claims := loadCentralBlocks(cfg.StatePath)
					c := claims.IPs[ip]
					c.Local = &localBlockClaim{At: autoBlockNow()}
					claims.put(ip, c)
					if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
						t.Fatal(err)
					}
				}
				recoverRead := denyClaims(t)
				if path == "deferred twice" {
					AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
				}
				setCustomerStanding(t, ip)
				AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
				recoverRead()
			}
			setCustomerStanding(t)
			AutoBlockIPs(cfg, nil)
			wantLocal(t, cfg, ip, 2)
			if len(b.promoted) != 0 {
				t.Fatalf("replayed a customer strike as a long block: %+v", b.promoted)
			}
		})
	}
}

// The replay must recover a completed extension, and must not extend
// an ordinary block just because the address has since lost standing.
func TestCentralClaimReplayKeepsCustomerDecision(t *testing.T) {
	const ip = "203.0.113.66"
	for _, customer := range []bool{false, true} {
		t.Run(map[bool]string{true: "lost standing", false: "earned standing"}[customer], func(t *testing.T) {
			cfg, b := claimSetup(t)
			setCustomerStanding(t)
			SetCustomerStanding(func(string) bool { return customer })
			at := time.Now().UTC()
			setAutoBlockNow(t, at)
			centralBlockOf(t, cfg, ip)
			original := loadBlockState(cfg.StatePath).IPs[0].ExpiresAt
			cfg.AutoResponse.PermBlockCount = 2
			savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {at.Add(-time.Hour)}}})
			write := persistAutoBlockState
			t.Cleanup(func() { persistAutoBlockState = write })
			persistAutoBlockState = func(string, *blockState) error { return os.ErrPermission }
			AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
			persistAutoBlockState = write
			if loadCentralBlocks(cfg.StatePath).IPs[ip].Local == nil {
				t.Fatal("claim was not retained for replay")
			}
			want, promotions := original, 0
			if !customer {
				want, promotions = at.Add(admission.LongLifetime), 1
			}
			customer = !customer
			AutoBlockIPs(cfg, nil)
			wantLocal(t, cfg, ip, 2)
			rows := loadBlockState(cfg.StatePath).IPs
			if len(rows) != 1 || !rows[0].ExpiresAt.Equal(want) || len(b.promoted) != promotions {
				t.Fatalf("replayed rows = %+v, promotions = %v, want end %v and %d promotions", rows, b.promoted, want, promotions)
			}
		})
	}
}

// repeatOffender returns a live config whose next block of ip is the one
// that reaches the repeat-offender count.
func repeatOffender(t *testing.T, ip string) (*config.Config, *engineLikeBlocker) {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	cfg.AutoResponse.BlockExpiry = "1h"
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = 2
	cfg.AutoResponse.PermBlockInterval = "24h"
	setAutoResponseLive(cfg)
	savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{ip: {time.Now().Add(-2 * time.Hour)}}})
	blocker := &engineLikeBlocker{liveBlocked: map[string]bool{}}
	prev, list := getIPBlocker(), GetChallengeIPList()
	SetIPBlocker(blocker)
	SetChallengeIPList(nil)
	t.Cleanup(func() { SetIPBlocker(prev); SetChallengeIPList(list) })
	return cfg, blocker
}

// A customer's address keeps its ordinary block however often it is
// blocked. Its blocks still count, so an address that loses its standing is
// a repeat offender at once.
func TestRepeatOffenderBlockSparesCustomers(t *testing.T) {
	const ip = "198.51.100.43"
	for _, tc := range []struct {
		name     string
		customer string
		long     int
	}{
		{"stranger", "192.0.2.1", 1},
		{"customer", ip, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, blocker := repeatOffender(t, ip)
			setCustomerStanding(t, tc.customer)
			actions := AutoBlockIPs(cfg, []alert.Finding{{
				Check: "wp_login_bruteforce", SourceIP: ip, Message: "WordPress brute force from " + ip, Timestamp: time.Now(),
			}})
			if len(blocker.tempCalls) != 1 || blocker.tempCalls[0].timeout != time.Hour {
				t.Fatalf("ordinary blocks = %+v, want one of 1h", blocker.tempCalls)
			}
			if len(blocker.promotions) != tc.long {
				t.Fatalf("30-day blocks = %+v, want %d", blocker.promotions, tc.long)
			}
			notices := 0
			for _, a := range actions {
				if strings.Contains(a.Message, "AUTO-PERMBLOCK") {
					notices++
				}
			}
			if notices != tc.long {
				t.Fatalf("30-day notices = %d, want %d: %+v", notices, tc.long, actions)
			}
			tracker := loadPermBlockTracker(cfg.StatePath)
			if len(tracker.IPs[ip]) != 2 || len(tracker.LongEnds) != tc.long {
				t.Fatalf("tracker = %+v, want 2 strikes and %d long blocks", tracker, tc.long)
			}
		})
	}
}

// A local claim on a block central intelligence placed follows the same rule.
func TestClaimedCentralBlockSparesCustomers(t *testing.T) {
	const ip = "203.0.113.70"
	for _, customer := range []bool{false, true} {
		cfg, _ := claimSetup(t)
		if customer {
			setCustomerStanding(t, ip)
		}
		centralBlockOf(t, cfg, ip)
		savePermBlockTracker(cfg.StatePath, &permBlockTracker{IPs: map[string][]time.Time{
			ip: {time.Now().Add(-3 * time.Hour), time.Now().Add(-2 * time.Hour)},
		}})
		AutoBlockIPs(cfg, []alert.Finding{wafFinding(ip)})
		wantLocal(t, cfg, ip, 3)
		if long := !loadPermBlockTracker(cfg.StatePath).LongEnds[ip].IsZero(); long == customer {
			t.Errorf("customer %v: 30-day block %v", customer, long)
		}
	}
}

// With default settings an address blocked again each time its block ends
// reaches the 30-day block.
func TestRepeatOffenderReachableWithDefaults(t *testing.T) {
	const ip = "198.51.100.44"
	cfg, err := config.LoadBytes([]byte("hostname: test\nauto_response:\n  permblock: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	count, interval := PermBlockLimits(cfg)
	at := time.Now().Add(-admission.LongLifetime)
	for i := 1; ; i++ {
		_, due, strikeErr := recordPermBlockStrike(dir, ip, count, interval, at, false)
		if strikeErr != nil {
			t.Fatal(strikeErr)
		}
		if due {
			return
		}
		if i > 10 {
			t.Fatalf("%d back-to-back blocks never qualified (count %d in %s)", i, count, interval)
		}
		// Detection takes a while after each block ends.
		at = at.Add(cfg.BlockExpiryDuration() + 6*time.Hour)
	}
}

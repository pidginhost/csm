package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
)

// An applied admission block reaches the legacy consumers after its threat
// row: the tracker row and the Critical auto_block finding in history,
// which the block digest and alerts read. The owner never waits for them:
// the tracker's lock can be held for a whole scan.
func TestAdmissionHandsAppliedBlocksToLegacyConsumers(t *testing.T) {
	dir := t.TempDir()
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	blockedAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	expires := blockedAt.Add(24 * time.Hour)
	row := appliedRow(t, "7", "203.0.113.47", expires)
	row.FindingID = "0123456789abcdef"
	data, err := json.Marshal(firewall.FirewallState{Blocked: []firewall.BlockedEntry{
		{IP: "203.0.113.47", Reason: "CSM auto-block: ssh_brute", Source: firewall.SourceAutoResponse, ActionID: string(row.Attempt.ID), BlockedAt: blockedAt, ExpiresAt: expires},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "firewall", "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SetGlobalThreatDBForTest(dir))
	previous := attackdb.Global()
	attackdb.SetGlobal(attackdb.NewForTest(map[string]*attackdb.IPRecord{"203.0.113.47": {IP: "203.0.113.47"}}))
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	cfg := &config.Config{StatePath: dir}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	d := New(cfg, st, nil, "")
	opts := d.admissionOptions(nil)
	withIncidentsReady(t)
	stop, served := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(served)
		d.appliedBlocks.serve(d, stop)
	}()
	t.Cleanup(func() {
		close(stop)
		<-served
	})

	held, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseTracker := func() { releaseOnce.Do(func() { close(release) }) }
	flushed := make(chan struct{})
	defer func() { releaseTracker(); <-flushed }()
	go func() {
		defer close(flushed)
		_, _ = checks.FlushAutoBlockState(dir, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	done := make(chan error, 1)
	go func() { done <- opts.Applied([]admission.AuditRow{row}) }()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		releaseTracker()
		t.Fatal("the applied block waited for the tracker lock")
	}
	releaseTracker()

	deadline := time.Now().Add(5 * time.Second)
	for {
		tracked := trackedAddresses(t, dir)
		notice := false
		history, _ := st.ReadHistory(10, 0)
		for _, f := range history {
			notice = notice || f.Check == "auto_block" && f.Severity == alert.Critical && f.SourceIP == "203.0.113.47"
		}
		if len(tracked) == 1 && tracked[0] == "203.0.113.47" && notice {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tracker %v, notice %v: the legacy consumers never recorded the block", tracked, notice)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// trackedAddresses reads the addresses the legacy tracker holds in dir.
func trackedAddresses(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "blocked_ips.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		IPs []struct {
			IP string `json:"ip"`
		} `json:"ips"`
	}
	if err = json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range s.IPs {
		out = append(out, b.IP)
	}
	return out
}

// A slow tracker cannot grow the best-effort backlog beyond the durable
// delivery bound. Refusing a batch keeps it in the audit outbox for retry.
func TestAppliedBlockQueueBacklogBound(t *testing.T) {
	q := &appliedBlockQueue{}
	full := make([]checks.AdmissionBlock, int(admission.MaxAuditSlots))
	if !q.add(full) {
		t.Fatal("empty consumer refused one full audit delivery")
	}
	if q.add([]checks.AdmissionBlock{{IP: "203.0.113.48"}}) {
		t.Fatal("full consumer accepted another record")
	}
}

// consumerFixture is a daemon whose verified firewall state names rows,
// with the threat, attack and history stores open and permanent-block
// strikes counted.
type consumerFixture struct {
	dir  string
	d    *Daemon
	st   *state.Store
	rows []admission.AuditRow
}

func newConsumerFixture(t *testing.T, addrs ...string) *consumerFixture {
	t.Helper()
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	blockedAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	fx := &consumerFixture{dir: dir, st: st}
	var blocked []firewall.BlockedEntry
	records := map[string]*attackdb.IPRecord{}
	for i, addr := range addrs {
		row := appliedRow(t, fmt.Sprint(i+1), addr, blockedAt.Add(time.Duration(i+1)*time.Hour))
		fx.rows = append(fx.rows, row)
		blocked = append(blocked, firewall.BlockedEntry{IP: addr, Reason: "CSM auto-block: ssh_brute", Source: firewall.SourceAutoResponse, ActionID: string(row.Attempt.ID), BlockedAt: blockedAt, ExpiresAt: row.ExpiresAt})
		records[addr] = &attackdb.IPRecord{IP: addr}
	}
	data, err := json.Marshal(firewall.FirewallState{Blocked: blocked})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "firewall", "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SetGlobalThreatDBForTest(dir))
	previous := attackdb.Global()
	attackdb.SetGlobal(attackdb.NewForTest(records))
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	cfg := &config.Config{StatePath: dir}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs, cfg.AutoResponse.PermBlock = true, true, true
	fx.d = New(cfg, st, nil, "")
	return fx
}

// serve runs the consumer until the test ends.
func (fx *consumerFixture) serve(t *testing.T) {
	t.Helper()
	stop, served := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(served)
		fx.d.appliedBlocks.serve(fx.d, stop)
	}()
	t.Cleanup(func() {
		close(stop)
		<-served
	})
}

func (fx *consumerFixture) pending() int {
	fx.d.appliedBlocks.mu.Lock()
	defer fx.d.appliedBlocks.mu.Unlock()
	return fx.d.appliedBlocks.queued
}

func (fx *consumerFixture) trackerIdle() bool {
	q := &fx.d.appliedBlocks
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.queued == 0 && len(q.recording) == 0
}

func (fx *consumerFixture) hasCentralClaim(t *testing.T, ip string) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fx.dir, "central_blocks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var claims struct{ IPs map[string]json.RawMessage }
	if err := json.Unmarshal(data, &claims); err != nil {
		t.Fatal(err)
	}
	_, found := claims.IPs[ip]
	return found
}

// recorded waits for the consumers to record want tracker rows and returns
// the tracked addresses in order, the strikes per address and the notices.
func (fx *consumerFixture) recorded(t *testing.T, want int) ([]string, map[string]int, int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	count := func() ([]string, int) {
		tracked := trackedAddresses(t, fx.dir)
		history, _ := fx.st.ReadHistory(100, 0)
		notices := 0
		for _, f := range history {
			if f.Check == "auto_block" && f.Severity == alert.Critical {
				notices++
			}
		}
		return tracked, notices
	}
	for {
		tracked, notices := count()
		if (len(tracked) >= want && notices >= want && fx.trackerIdle()) || time.Now().After(deadline) {
			// Let a wrongly repeated batch land before counting.
			time.Sleep(100 * time.Millisecond)
			tracked, notices = count()
			strikes := map[string]int{}
			var tracker struct {
				IPs map[string][]time.Time `json:"ips"`
			}
			if data, err := os.ReadFile(filepath.Join(fx.dir, "permblock_tracker.json")); err == nil {
				if err = json.Unmarshal(data, &tracker); err != nil {
					t.Fatal(err)
				}
			}
			for ip, times := range tracker.IPs {
				strikes[ip] = len(times)
			}
			return tracked, strikes, notices
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Shutdown never waits for a consumer stuck behind a scan's tracker lock
// longer than the scan holds it: the owner's hand-off returns while the
// lock is held, and after the stop signal the scan, the consumer and the
// daemon's wait group all finish.
func TestAppliedConsumerShutdownReleasesTracker(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	fx := newConsumerFixture(t, "203.0.113.51")
	held, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseScan := func() { releaseOnce.Do(func() { close(release) }) }
	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		_, _ = checks.FlushAutoBlockState(fx.dir, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	defer func() { releaseScan(); <-scanned }()
	<-held
	fx.d.wg.Add(1)
	go func() {
		defer fx.d.wg.Done()
		fx.d.appliedBlocks.serve(fx.d, fx.d.stopCh)
	}()
	done := make(chan error, 1)
	go func() { done <- fx.d.consumeAppliedBlocks(fx.rows) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hand-off waited for the tracker lock")
	}
	close(fx.d.stopCh)
	releaseScan()
	waited := make(chan struct{})
	go func() { fx.d.wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("the consumer did not stop after the scan released the tracker")
	}
	<-scanned
	// A delivery after the consumer stopped is refused and keeps nothing in
	// memory, so the audit outbox redelivers it at the next start.
	if err := fx.d.consumeAppliedBlocks(fx.rows); err == nil || fx.pending() != 0 {
		t.Fatalf("late delivery: %v, %d pending; want a refusal with nothing kept", err, fx.pending())
	}
}

// A block the owner applies while the daemon stops, after the consumer has
// exited, is not lost: the delivery is refused, so the audit row stays
// pending, and the next process records it once.
func TestAppliedBlockDeliveredDuringShutdownIsRecordedNextStart(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	fx := newConsumerFixture(t, "203.0.113.55")
	stop := make(chan struct{})
	close(stop)
	fx.d.appliedBlocks.serve(fx.d, stop)
	if err := fx.d.consumeAppliedBlocks(fx.rows); err == nil {
		t.Fatal("a stopped consumer accepted a delivery it will never record")
	}
	next := &consumerFixture{dir: fx.dir, st: fx.st, rows: fx.rows, d: New(fx.d.cfg, fx.st, nil, "")}
	next.serve(t)
	if err := next.d.consumeAppliedBlocks(next.rows); err != nil {
		t.Fatal(err)
	}
	tracked, strikes, notices := next.recorded(t, 1)
	if len(tracked) != 1 || tracked[0] != "203.0.113.55" || strikes["203.0.113.55"] != 1 || notices != 1 {
		t.Fatalf("tracker %v, strikes %v, notices %d; want the block recorded once", tracked, strikes, notices)
	}
}

// The consumers run only after the durable threat write: a failed write
// queues nothing for them, and its retry records each block once. Rows
// whose firewall row was removed, names another action or another expiry
// queue nothing. A full consumer refuses the delivery so the audit outbox
// retries it, and the retry after a drain records it once.
func TestAppliedConsumersFollowDurableThreatWrite(t *testing.T) {
	storeDir := t.TempDir()
	sdb, cleanup := openTestBoltStore(t, storeDir)
	fx := newConsumerFixture(t, "203.0.113.52")
	if err := sdb.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fx.d.consumeAppliedBlocks(fx.rows); err == nil {
		t.Fatal("a failed threat write reported consumption")
	}
	if fx.pending() != 0 {
		t.Fatalf("a failed threat write queued %d blocks for the consumers", fx.pending())
	}
	cleanup()
	_, cleanup = openTestBoltStore(t, storeDir)
	t.Cleanup(cleanup)
	t.Cleanup(checks.SetGlobalThreatDBForTest(fx.dir))
	removed, other, expiry := appliedRow(t, "7", "203.0.113.57", fx.rows[0].ExpiresAt), fx.rows[0], fx.rows[0]
	other.Attempt.ID = admission.ActionID("act_" + strings.Repeat("8", 32))
	expiry.ExpiresAt = expiry.ExpiresAt.Add(time.Minute)
	if err := fx.d.consumeAppliedBlocks([]admission.AuditRow{removed, other, expiry}); err != nil {
		t.Fatal(err)
	}
	if fx.pending() != 0 {
		t.Fatalf("rows without a standing firewall row queued %d blocks", fx.pending())
	}
	full := make([]checks.AdmissionBlock, int(admission.MaxAuditSlots))
	fx.d.appliedBlocks.mu.Lock()
	fx.d.appliedBlocks.pending, fx.d.appliedBlocks.queued = []appliedWork{{blocks: full}}, len(full)
	fx.d.appliedBlocks.mu.Unlock()
	if err := fx.d.consumeAppliedBlocks(fx.rows); err == nil {
		t.Fatal("a full consumer accepted the delivery")
	}
	if fx.pending() != len(full) {
		t.Fatalf("a refused delivery changed the backlog to %d", fx.pending())
	}
	fx.d.appliedBlocks.mu.Lock()
	fx.d.appliedBlocks.pending, fx.d.appliedBlocks.queued = nil, 0
	fx.d.appliedBlocks.mu.Unlock()
	if err := fx.d.consumeAppliedBlocks(fx.rows); err != nil {
		t.Fatal(err)
	}
	fx.serve(t)
	tracked, strikes, notices := fx.recorded(t, 1)
	if len(tracked) != 1 || tracked[0] != "203.0.113.52" || strikes["203.0.113.52"] != 1 || notices != 1 {
		t.Fatalf("tracker %v, strikes %v, notices %d; want one of each", tracked, strikes, notices)
	}
}

// Blocks are recorded in delivery order, and a repeated delivery adds no
// row, strike or notice.
func TestAdmissionAppliedConsumerBatchOrder(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	fx := newConsumerFixture(t, "203.0.113.53", "203.0.113.54")
	for range 2 {
		if err := fx.d.consumeAppliedBlocks(fx.rows); err != nil {
			t.Fatal(err)
		}
	}
	fx.serve(t)
	tracked, strikes, notices := fx.recorded(t, 2)
	if !slices.Equal(tracked, []string{"203.0.113.53", "203.0.113.54"}) || strikes["203.0.113.53"] != 1 || strikes["203.0.113.54"] != 1 || notices != 2 {
		t.Fatalf("tracker %v, strikes %v, notices %d; want both once, in order", tracked, strikes, notices)
	}
}

func TestAdmissionCentralDeliveryKeepsOwnership(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	const ip, local = "203.0.113.73", "203.0.113.74"
	fx := newConsumerFixture(t, ip, local)
	fx.rows[0].CentralOnly = true
	for range 2 {
		if err := fx.d.consumeAppliedBlocks(fx.rows); err != nil {
			t.Fatal(err)
		}
	}
	standing, err := fx.d.standingAppliedBlocks(fx.rows)
	if err != nil || len(standing) != 2 {
		t.Fatalf("standing = %+v, %v", standing, err)
	}
	entries := make(map[string]firewall.BlockedEntry)
	for i, b := range standing {
		entries[b.IP] = firewall.BlockedEntry{IP: b.IP, ActionID: string(fx.rows[i].Attempt.ID), BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt}
	}
	pending := make(map[string]bool)
	fx.d.admissionOptions(nil).QueuedCentralBlocks(entries, pending)
	if !pending[ip] || len(pending) != 1 {
		t.Fatalf("queued central blocks = %v", pending)
	}
	// Another admission action can use the same lease timestamps.
	entry := entries[ip]
	entry.ActionID = "replacement"
	entries[ip] = entry
	pending = make(map[string]bool)
	fx.d.admissionOptions(nil).QueuedCentralBlocks(entries, pending)
	if pending[ip] {
		t.Fatal("a replacement inherited a queued central delivery")
	}
	fx.serve(t)
	tracked, strikes, notices := fx.recorded(t, 2)
	if !slices.Equal(tracked, []string{ip, local}) || strikes[ip] != 0 || strikes[local] != 1 || notices != 2 {
		t.Fatalf("tracker %v, strikes %v, notices %d", tracked, strikes, notices)
	}
	data, err := os.ReadFile(filepath.Join(fx.dir, "central_blocks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		IPs map[string]struct {
			Admission bool
			ActionID  string    `json:"action_id"`
			ExpiresAt time.Time `json:"expires_at"`
		}
	}
	if err := json.Unmarshal(data, &claims); err != nil || len(claims.IPs) != 1 || !claims.IPs[ip].Admission || claims.IPs[ip].ActionID != string(fx.rows[0].Attempt.ID) || !claims.IPs[ip].ExpiresAt.Equal(fx.rows[0].ExpiresAt) {
		t.Fatalf("claims = %+v, error %v", claims, err)
	}
}

// A claim notice the owner sends after a central row's delivery reaches the
// tracker after that row: the block ends local, with one strike.
func TestAdmissionClaimNoticeFollowsAppliedRow(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	const ip = "203.0.113.75"
	fx := newConsumerFixture(t, ip)
	fx.rows[0].CentralOnly = true
	if err := fx.d.consumeAppliedBlocks(fx.rows); err != nil {
		t.Fatal(err)
	}
	fx.d.admissionOptions(nil).Claimed([]admission.BlockClaim{{IP: ip, EffectRef: admission.EffectRef{Action: fx.rows[0].Attempt.ID, ExpiresAt: fx.rows[0].ExpiresAt}}})
	fx.serve(t)
	tracked, strikes, notices := fx.recorded(t, 1)
	if !slices.Equal(tracked, []string{ip}) || strikes[ip] != 1 || notices != 1 || fx.hasCentralClaim(t, ip) {
		t.Fatalf("claimed block: tracker %v, strikes %v, notices %d", tracked, strikes, notices)
	}
}

func TestEarlyAdmissionClaimSkipsPreviousBlock(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	const ip = "203.0.113.76"
	fx := newConsumerFixture(t, ip)
	blocks, err := fx.d.standingAppliedBlocks(fx.rows)
	if err != nil || len(blocks) != 1 {
		t.Fatalf("standing blocks = %v, %v", blocks, err)
	}
	old := blocks[0]
	old.ActionID = "act_" + strings.Repeat("9", 32)
	old.CentralOnly = true
	old.BlockedAt = old.BlockedAt.Add(-time.Hour)
	// A replacement in the same episode can keep the earlier expiry.
	checks.RecordAdmissionBlocks(fx.d.cfg, []checks.AdmissionBlock{old})
	fx.d.admissionOptions(nil).Claimed([]admission.BlockClaim{{IP: ip, EffectRef: admission.EffectRef{Action: fx.rows[0].Attempt.ID, ExpiresAt: fx.rows[0].ExpiresAt}}})
	if err := fx.d.consumeAppliedBlocks(fx.rows); err != nil {
		t.Fatal(err)
	}
	fx.serve(t)
	tracked, strikes, notices := fx.recorded(t, 1)
	if len(tracked) != 2 || notices != 1 || strikes[ip] != 1 || fx.hasCentralClaim(t, ip) {
		t.Fatalf("replacement: tracker %v, strikes %v, notices %d", tracked, strikes, notices)
	}
}

func TestStoppedAppliedQueueClearsItemCount(t *testing.T) {
	var q appliedBlockQueue
	if !q.addClaims([]admission.BlockClaim{{IP: "203.0.113.77"}}) {
		t.Fatal("empty queue refused a claim")
	}
	stop := make(chan struct{})
	close(stop)
	q.serve(nil, stop)
	if q.queued != 0 || len(q.pending) != 0 {
		t.Fatalf("stopped queue retains %d items in %d batches", q.queued, len(q.pending))
	}
}

// A scan holds the tracker lock. Even after the worker takes its batches,
// the row counts as pending. Stopping finishes the active tracker write and
// discards the following notice.
func TestAppliedWorkerStopsBetweenBatches(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	const ip = "203.0.113.78"
	fx := newConsumerFixture(t, ip)
	fx.rows[0].CentralOnly = true
	blocks, err := fx.d.standingAppliedBlocks(fx.rows)
	if err != nil || len(blocks) != 1 {
		t.Fatalf("standing blocks = %v, %v", blocks, err)
	}
	b := blocks[0]
	q := &fx.d.appliedBlocks
	if !q.add(blocks) || !q.addClaims([]admission.BlockClaim{{IP: ip, EffectRef: admission.EffectRef{Action: admission.ActionID(b.ActionID), ExpiresAt: b.ExpiresAt}}}) {
		t.Fatal("queue refused the block or its claim")
	}
	stop, served := make(chan struct{}), make(chan struct{})
	_, err = checks.FlushAutoBlockState(fx.dir, func() error {
		go func() { defer close(served); q.serve(fx.d, stop) }()
		defer close(stop)
		for deadline := time.Now().Add(5 * time.Second); fx.pending() != 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				return errors.New("worker never took the queued batches")
			}
		}
		pending := make(map[string]bool)
		q.centralPending(map[string]firewall.BlockedEntry{ip: {IP: ip, ActionID: b.ActionID, BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt}}, pending)
		if !pending[ip] {
			return errors.New("in-flight central block absent from pending")
		}
		return nil
	})
	<-served
	if err != nil {
		t.Fatal(err)
	}
	tracked, strikes, notices := fx.recorded(t, 1)
	if !slices.Equal(tracked, []string{ip}) || strikes[ip] != 0 || notices != 1 {
		t.Fatalf("shutdown recorded %v, strikes %v, notices %d", tracked, strikes, notices)
	}
}

// An ownership record written before action IDs were kept can still be
// claimed when the verified firewall row proves which block it belongs to.
func TestAdmissionClaimMatchesOlderOwnershipRecord(t *testing.T) {
	_, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	const ip = "203.0.113.79"
	fx := newConsumerFixture(t, ip)
	blocks, err := fx.d.standingAppliedBlocks(fx.rows)
	if err != nil || len(blocks) != 1 {
		t.Fatalf("standing blocks = %v, %v", blocks, err)
	}
	action := admission.ActionID(blocks[0].ActionID)
	blocks[0].CentralOnly, blocks[0].ActionID = true, ""
	checks.RecordAdmissionBlocks(fx.d.cfg, blocks)
	notice := admission.BlockClaim{IP: ip, EffectRef: admission.EffectRef{Action: action, ExpiresAt: blocks[0].ExpiresAt}}
	wrong := notice
	wrong.Action = admission.ActionID("act_" + strings.Repeat("9", 32))
	checks.RecordAdmissionClaims(fx.d.cfg, []admission.BlockClaim{wrong})
	if !fx.hasCentralClaim(t, ip) {
		t.Fatal("a different action consumed the old ownership record")
	}
	checks.RecordAdmissionClaims(fx.d.cfg, []admission.BlockClaim{notice})
	if fx.hasCentralClaim(t, ip) {
		t.Fatal("matching action left the old ownership record in place")
	}
}

// Bursts of the same kind share one tracker write. Claims and blocks
// retain their relative order, and capacity still counts every item.
func TestAppliedQueueBatchesAdjacentDeliveries(t *testing.T) {
	var q appliedBlockQueue
	blocks := []checks.AdmissionBlock{{IP: "192.0.2.1"}}
	claim := []admission.BlockClaim{{IP: "192.0.2.1"}}
	for range 2 {
		if !q.add(blocks) {
			t.Fatal("queue refused an applied block")
		}
	}
	for range 2 {
		if !q.addClaims(claim) {
			t.Fatal("queue refused a claim")
		}
	}
	if !q.add(blocks) {
		t.Fatal("queue refused the block following the claims")
	}
	if q.queued != 5 || len(q.pending) != 3 || len(q.pending[0].blocks) != 2 || len(q.pending[1].claims) != 2 || len(q.pending[2].blocks) != 1 {
		t.Fatalf("queued %d items in batches %+v", q.queued, q.pending)
	}
	// The queue owns accepted work until the worker records it.
	blocks[0].IP, claim[0].IP = "192.0.2.2", "192.0.2.3"
	if q.pending[2].blocks[0].IP != "192.0.2.1" || q.pending[1].claims[0].IP != "192.0.2.1" {
		t.Fatal("caller changed queued work")
	}
}

func TestAppliedConsumerMatchesIPv6Aliases(t *testing.T) {
	fx := newConsumerFixture(t, "2001:db8:0:0:0:0:0:9")
	blocks, err := fx.d.standingAppliedBlocks(fx.rows)
	if err != nil || len(blocks) != 1 || blocks[0].IP != "2001:db8::9" {
		t.Fatalf("standing blocks = %+v, %v", blocks, err)
	}
}

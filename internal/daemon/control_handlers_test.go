package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/threatintel"
)

// newListenerForTest builds a ControlListener wired to a minimal
// in-memory Daemon: an on-disk state.Store under t.TempDir, a buffered
// alert channel, and a zero-value config whose empty Integrity.BinaryHash
// makes integrity.Verify a no-op (the "not baselined" path). No Unix
// socket is created; these tests drive dispatch() / handle*() directly.
func newListenerForTest(t *testing.T) *ControlListener {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d := &Daemon{
		cfg:       &config.Config{},
		store:     st,
		alertCh:   make(chan alert.Finding, 8),
		version:   "test",
		startTime: time.Now().Add(-90 * time.Second),
	}
	config.SetActive(d.cfg)
	t.Cleanup(func() { config.SetActive(nil) })
	return &ControlListener{d: d}
}

// --- parseTier --------------------------------------------------------

func TestParseTier(t *testing.T) {
	cases := []struct {
		in   string
		want checks.Tier
		err  bool
	}{
		{"critical", checks.TierCritical, false},
		{"deep", checks.TierDeep, false},
		{"all", checks.TierAll, false},
		{"", checks.TierAll, false},
		{"bogus", "", true},
	}
	for _, tc := range cases {
		got, err := parseTier(tc.in)
		if tc.err {
			if err == nil {
				t.Errorf("parseTier(%q) expected error, got tier=%v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTier(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseTier(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// --- dispatch ---------------------------------------------------------

func TestDispatchBadJSON(t *testing.T) {
	c := newListenerForTest(t)
	resp := c.dispatch([]byte("{not json"))
	if resp.OK {
		t.Fatal("bad JSON must produce OK=false")
	}
	if !strings.Contains(resp.Error, "bad request") {
		t.Errorf("expected bad-request error, got %q", resp.Error)
	}
}

func TestDispatchUnknownCommand(t *testing.T) {
	c := newListenerForTest(t)
	raw, _ := json.Marshal(control.Request{Cmd: "nope"})
	resp := c.dispatch(raw)
	if resp.OK {
		t.Fatal("unknown cmd must produce OK=false")
	}
	if !strings.Contains(resp.Error, "unknown command") {
		t.Errorf("expected unknown-command error, got %q", resp.Error)
	}
}

func TestDispatchStatusHappyPath(t *testing.T) {
	c := newListenerForTest(t)
	raw, _ := json.Marshal(control.Request{Cmd: control.CmdStatus})
	resp := c.dispatch(raw)
	if !resp.OK {
		t.Fatalf("status must succeed, got error=%q", resp.Error)
	}
	var status control.StatusResult
	if err := json.Unmarshal(resp.Result, &status); err != nil {
		t.Fatalf("unmarshal status result: %v", err)
	}
	if status.Version != "test" {
		t.Errorf("version: got %q want %q", status.Version, "test")
	}
	if status.UptimeSec < 1 {
		t.Errorf("uptime must reflect startTime, got %d", status.UptimeSec)
	}
}

// --- handleHistoryRead ------------------------------------------------

func TestHandleHistoryReadClampsLimit(t *testing.T) {
	c := newListenerForTest(t)
	openStoreForTest(t)

	// Seed 150 findings so the default-of-100 clamp and the
	// under/over-range branches produce observably different page
	// sizes. An empty store would mask every branch.
	seed := make([]alert.Finding, 150)
	for i := range seed {
		seed[i] = alert.Finding{
			Severity: alert.Warning,
			Check:    "seed",
			Message:  fmt.Sprintf("finding-%d", i),
		}
	}
	c.d.store.AppendHistory(seed)

	cases := []struct {
		name      string
		args      control.HistoryReadArgs
		wantPage  int // len(Findings) after clamping
		wantTotal int
	}{
		{"zero limit clamps to default 100", control.HistoryReadArgs{Limit: 0}, 100, 150},
		{"negative limit clamps to default 100", control.HistoryReadArgs{Limit: -5}, 100, 150},
		{"over-1000 limit clamps to default 100", control.HistoryReadArgs{Limit: 9999}, 100, 150},
		{"valid limit preserved", control.HistoryReadArgs{Limit: 50}, 50, 150},
		{"boundary limit 1000 preserved (returns all 150)", control.HistoryReadArgs{Limit: 1000}, 150, 150},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.args)
			res, err := c.handleHistoryRead(raw)
			if err != nil {
				t.Fatalf("handleHistoryRead: %v", err)
			}
			r, ok := res.(control.HistoryReadResult)
			if !ok {
				t.Fatalf("result type: got %T", res)
			}
			if got := len(r.Findings); got != tc.wantPage {
				t.Errorf("page size: got %d, want %d", got, tc.wantPage)
			}
			if r.Total != tc.wantTotal {
				t.Errorf("total: got %d, want %d", r.Total, tc.wantTotal)
			}
		})
	}
}

func TestHandleHistoryReadNegativeOffsetClamped(t *testing.T) {
	c := newListenerForTest(t)
	raw, _ := json.Marshal(control.HistoryReadArgs{Limit: 10, Offset: -3})
	if _, err := c.handleHistoryRead(raw); err != nil {
		t.Fatalf("negative offset must be clamped silently, got error: %v", err)
	}
}

func TestHandleHistoryReadBadJSON(t *testing.T) {
	c := newListenerForTest(t)
	_, err := c.handleHistoryRead(json.RawMessage("{not json"))
	if err == nil {
		t.Fatal("bad args JSON must surface as an error")
	}
	if !strings.Contains(err.Error(), "parsing args") {
		t.Errorf("expected parsing-args error, got %v", err)
	}
}

func TestHandleHistoryReadEmptyArgs(t *testing.T) {
	c := newListenerForTest(t)
	// Zero-length args is the default wire form for commands that
	// carry no parameters; it must not error.
	if _, err := c.handleHistoryRead(nil); err != nil {
		t.Fatalf("empty args must be treated as defaults, got: %v", err)
	}
}

// --- handleStatus -----------------------------------------------------

func TestHandleStatusZeroStartTime(t *testing.T) {
	c := newListenerForTest(t)
	c.d.startTime = time.Time{} // regress the "uptime==0 when not set" branch
	res, err := c.handleStatus(nil)
	if err != nil {
		t.Fatalf("handleStatus: %v", err)
	}
	status := res.(control.StatusResult)
	if status.UptimeSec != 0 {
		t.Errorf("zero startTime must yield zero uptime, got %d", status.UptimeSec)
	}
	if status.LatestScanTime != "" {
		t.Errorf("never-scanned store must report empty time, got %q", status.LatestScanTime)
	}
}

// --- handleRulesReload / handleGeoIPReload ----------------------------

func TestHandleRulesReloadReturnsStatus(t *testing.T) {
	c := newListenerForTest(t)
	// No signatures.Global and no yara.Active means reloadSignatures
	// short-circuits through both nil guards — still returns a valid
	// response.
	res, err := c.handleRulesReload(nil)
	if err != nil {
		t.Fatalf("handleRulesReload: %v", err)
	}
	m, ok := res.(map[string]string)
	if !ok {
		t.Fatalf("result type: got %T", res)
	}
	if m["status"] != "reloaded" {
		t.Errorf("status: got %q", m["status"])
	}
}

func TestHandleGeoIPReloadReturnsStatus(t *testing.T) {
	c := newListenerForTest(t)
	// publishGeoIP locks geoipMu and, with d.geoipDB == nil, tries to
	// open a fresh db under cfg.StatePath/geoip. Point StatePath at a
	// temp dir so the attempt doesn't accidentally touch real state.
	c.d.cfg.StatePath = t.TempDir()
	res, err := c.handleGeoIPReload(nil)
	if err != nil {
		t.Fatalf("handleGeoIPReload: %v", err)
	}
	m, ok := res.(map[string]string)
	if !ok {
		t.Fatalf("result type: got %T", res)
	}
	if m["status"] != "reloaded" {
		t.Errorf("status: got %q", m["status"])
	}
}

// --- handleTierRun ----------------------------------------------------

func TestHandleTierRunBadArgsJSON(t *testing.T) {
	c := newListenerForTest(t)
	_, err := c.handleTierRun(json.RawMessage("{not json"))
	if err == nil {
		t.Fatal("bad args JSON must produce an error")
	}
	if !strings.Contains(err.Error(), "parsing args") {
		t.Errorf("expected parsing-args error, got %v", err)
	}
}

func TestHandleTierRunBadTier(t *testing.T) {
	c := newListenerForTest(t)
	raw, _ := json.Marshal(control.TierRunArgs{Tier: "bogus"})
	_, err := c.handleTierRun(raw)
	if err == nil {
		t.Fatal("bad tier must produce an error")
	}
	if !strings.Contains(err.Error(), "unknown tier") {
		t.Errorf("expected unknown-tier error, got %v", err)
	}
}

// writeFakeBinary puts a known byte string at path and returns it.
// Used to force an integrity.Verify mismatch deterministically.
func writeFakeBinary(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "csm-fake-binary")
	if err := os.WriteFile(p, []byte("not-the-real-binary"), 0600); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return p
}

func TestHandleTierRunIntegrityFailAlertsFlow(t *testing.T) {
	c := newListenerForTest(t)
	c.d.binaryPath = writeFakeBinary(t)
	// A deliberately wrong BinaryHash forces Verify to fail.
	c.d.cfg.Integrity.BinaryHash = "sha256:deadbeef"

	raw, _ := json.Marshal(control.TierRunArgs{Tier: "critical", Alerts: true})
	_, err := c.handleTierRun(raw)
	if err == nil {
		t.Fatal("integrity mismatch must produce an error")
	}
	if !strings.Contains(err.Error(), "integrity verify failed") {
		t.Errorf("expected integrity-verify error, got %v", err)
	}
	// Alerts=true must have queued a Critical integrity finding.
	select {
	case f := <-c.d.alertCh:
		if f.Check != "integrity" || f.Severity != alert.Critical {
			t.Errorf("unexpected finding queued: %+v", f)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected an integrity finding on alertCh")
	}
}

func TestHandleTierRunIntegrityFailNoAlertsFlag(t *testing.T) {
	c := newListenerForTest(t)
	c.d.binaryPath = writeFakeBinary(t)
	c.d.cfg.Integrity.BinaryHash = "sha256:deadbeef"

	raw, _ := json.Marshal(control.TierRunArgs{Tier: "critical", Alerts: false})
	if _, err := c.handleTierRun(raw); err == nil {
		t.Fatal("integrity mismatch must produce an error even when Alerts=false")
	}
	// Alerts=false must NOT have queued anything.
	select {
	case f := <-c.d.alertCh:
		t.Errorf("no alert expected when Alerts=false, got %+v", f)
	default:
	}
}

func TestHandleTierRunIntegrityFailChannelSaturatedDropsTracked(t *testing.T) {
	c := newListenerForTest(t)
	c.d.binaryPath = writeFakeBinary(t)
	c.d.cfg.Integrity.BinaryHash = "sha256:deadbeef"
	// Single-slot channel that we pre-fill so the select hits default.
	c.d.alertCh = make(chan alert.Finding, 1)
	c.d.alertCh <- alert.Finding{Check: "placeholder"}

	before := c.d.DroppedAlerts()
	raw, _ := json.Marshal(control.TierRunArgs{Tier: "critical", Alerts: true})
	if _, err := c.handleTierRun(raw); err == nil {
		t.Fatal("integrity mismatch must still error")
	}
	after := c.d.DroppedAlerts()
	if after != before+1 {
		t.Errorf("droppedAlerts must increment when channel is full: before=%d after=%d",
			before, after)
	}
}

func TestVerifyTierRunIntegrityUsesActiveConfigAfterReload(t *testing.T) {
	c := newListenerForTest(t)
	c.d.binaryPath = writeFakeBinary(t)
	binaryHash, err := integrity.HashFile(c.d.binaryPath)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "csm.yaml")
	oldCfg := &config.Config{ConfigFile: cfgPath}
	oldCfg.Thresholds.MailQueueWarn = 100
	if signErr := integrity.SignAndSaveAtomic(oldCfg, binaryHash); signErr != nil {
		t.Fatalf("sign old config: %v", signErr)
	}
	staleCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load old config: %v", err)
	}

	newCfg := &config.Config{ConfigFile: cfgPath}
	newCfg.Thresholds.MailQueueWarn = 250
	if signErr := integrity.SignAndSaveAtomic(newCfg, binaryHash); signErr != nil {
		t.Fatalf("sign new config: %v", signErr)
	}
	activeCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load new config: %v", err)
	}

	c.d.cfg = staleCfg
	config.SetActive(activeCfg)

	if err := integrity.Verify(c.d.binaryPath, c.d.cfg); err == nil {
		t.Fatal("precondition failed: startup config should be stale after reload")
	}
	if err := c.verifyTierRunIntegrity(); err != nil {
		t.Fatalf("tier-run integrity should use active config: %v", err)
	}
}

// --- dispatch end-to-end for every known command ----------------------

// Covers the dispatch switch's non-error branches and the Response
// envelope marshal path. Each command is issued through the same entry
// point the Unix socket uses.
func TestDispatchRoutesEveryKnownCommand(t *testing.T) {
	c := newListenerForTest(t)
	c.d.cfg.StatePath = t.TempDir() // for handleGeoIPReload's OpenFresh
	t.Cleanup(func() { threatintel.PublishFetchedRanges(nil) })
	_, n, err := net.ParseCIDR("18.97.9.96/29")
	if err != nil {
		t.Fatal(err)
	}
	if err := threatintel.SaveFetchedRanges(filepath.Join(c.d.cfg.StatePath, "botranges.json"), map[string][]*net.IPNet{"perplexitybot": {n}}); err != nil {
		t.Fatalf("seed bot ranges cache: %v", err)
	}

	cmds := []string{
		control.CmdStatus,
		control.CmdHistoryRead,
		control.CmdRulesReload,
		control.CmdGeoIPReload,
		control.CmdBotRangesReload,
	}
	for _, cmd := range cmds {
		t.Run(cmd, func(t *testing.T) {
			raw, _ := json.Marshal(control.Request{Cmd: cmd})
			resp := c.dispatch(raw)
			if !resp.OK {
				t.Fatalf("%s: dispatch must succeed, got error=%q", cmd, resp.Error)
			}
			if len(resp.Result) == 0 || resp.Result[0] != '{' {
				t.Errorf("%s: result must be a JSON object, got %s", cmd, resp.Result)
			}
		})
	}
}

// --- fuzz seed for dispatch JSON parsing ------------------------------

// FuzzDispatch exercises the JSON parser for the request envelope with
// attacker-shaped input. The handler must never panic regardless of
// payload; the invariant is "every input yields a well-formed Response".
func FuzzDispatch(f *testing.F) {
	seeds := [][]byte{
		nil,
		[]byte(""),
		[]byte("{"),
		[]byte("null"),
		[]byte(`{"cmd":""}`),
		[]byte(`{"cmd":"status"}`),
		[]byte(`{"cmd":"history.read","args":{"limit":-1}}`),
		[]byte(`{"cmd":"tier.run","args":{"tier":""}}`),
		[]byte(`{"cmd":"tier.run","args":"not-an-object"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	c := newListenerForFuzz(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		resp := c.dispatch(in)
		// Every branch must produce a well-formed envelope. OK=true
		// requires a Result; OK=false requires an Error.
		if resp.OK && len(resp.Result) == 0 {
			t.Errorf("OK response missing Result: in=%q", in)
		}
		if !resp.OK && resp.Error == "" {
			t.Errorf("error response missing Error text: in=%q", in)
		}
	})
}

// --- Phase 2 dispatch / tier.run contract ----------------------------

func TestDispatchUnknownPhase2Commands(t *testing.T) {
	// Every new phase 2 command must be wired; a stub handler that
	// returns "not implemented" is fine, but the dispatcher must not
	// return "unknown command".
	redirectControlSocket(t)
	d := newDaemonForListener(t)
	// handleBaseline is now a real handler that falls through to
	// checks.RunAll when history is empty and Confirm=false — that
	// spawns the full host scan and hangs this test for minutes. Seed
	// a bbolt store.Global() with one history entry so the Confirm
	// gate short-circuits before RunAll is reached. Same rationale as
	// newListenerForFuzz's forced-integrity-fail trick for tier.run.
	seedHistoryForBaselineTest(t, d, 1)
	listener, err := NewControlListener(d)
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer listener.Stop()

	cmds := []string{
		control.CmdBaseline,
		control.CmdFirewallStatus,
		control.CmdFirewallState,
		control.CmdFirewallBlock,
		control.CmdFirewallUnblock,
		control.CmdFirewallAllow,
		control.CmdFirewallRemoveAllow,
		control.CmdFirewallAllowPort,
		control.CmdFirewallRemovePort,
		control.CmdFirewallTempBan,
		control.CmdFirewallTempAllow,
		control.CmdFirewallPorts,
		control.CmdFirewallGrep,
		control.CmdFirewallAudit,
		control.CmdFirewallDenySubnet,
		control.CmdFirewallRemoveSubnet,
		control.CmdFirewallDenyFile,
		control.CmdFirewallAllowFile,
		control.CmdFirewallFlush,
		control.CmdFirewallRestart,
		control.CmdFirewallApplyConfirmed,
		control.CmdFirewallConfirm,
	}
	for _, cmd := range cmds {
		resp := listener.dispatch([]byte(`{"cmd":"` + cmd + `"}`))
		if resp.Error == `unknown command: "`+cmd+`"` {
			t.Errorf("command %q fell through to default case; wire it up in dispatch", cmd)
		}
	}
}

// Unit-test coverage for the FindingList / AppendHistory branches inside
// handleTierRun would require stubbing checks.RunTier, which the package
// does not support (newListenerForFuzz documents the same limitation: a
// real tier.run spins up host scans and hangs CI for several minutes).
// The scoped dry-run behaviour is covered at the checks runner level.

// newListenerForFuzz is the f.Fuzz-compatible twin of
// newListenerForTest. Unlike the direct handler tests, the fuzzer
// cannot pin which handler a seed reaches — so BinaryHash is set to a
// value that deliberately fails integrity.Verify, short-circuiting any
// `tier.run` seed before it touches checks.RunTier. Without this, a
// valid `tier.run` seed with BinaryHash="" would pass integrity and
// spin up the full critical tier, hanging CI for 5+ minutes.
func newListenerForFuzz(f *testing.F) *ControlListener {
	f.Helper()
	st, err := state.Open(f.TempDir())
	if err != nil {
		f.Fatalf("state.Open: %v", err)
	}
	f.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{StatePath: f.TempDir()}
	cfg.Integrity.BinaryHash = "sha256:fuzz-force-integrity-fail"
	d := &Daemon{
		cfg:        cfg,
		binaryPath: "/nonexistent-fuzz-binary",
		store:      st,
		alertCh:    make(chan alert.Finding, 8),
		version:    "fuzz",
	}
	config.SetActive(cfg)
	f.Cleanup(func() { config.SetActive(nil) })
	return &ControlListener{d: d}
}

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// ---------------------------------------------------------------------------
// initGeoIP — exercises the method with a nonexistent geoip dir
// ---------------------------------------------------------------------------

func TestInitGeoIP_NonexistentDir(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	d := New(cfg, nil, nil, "")
	// No geoip subdir exists, so geoip.Open returns nil. Should not panic.
	d.initGeoIP()
	if d.geoipDB != nil {
		t.Error("geoipDB should be nil when no DB files exist")
	}
}

func TestInitGeoIP_EmptyGeoIPDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "geoip"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StatePath: dir}
	d := New(cfg, nil, nil, "")
	d.initGeoIP()
	// Empty geoip dir has no mmdb files, so Open returns nil.
	if d.geoipDB != nil {
		t.Error("geoipDB should be nil when geoip dir is empty")
	}
}

// ---------------------------------------------------------------------------
// publishGeoIP — exercises both branches (existing DB and nil DB)
// ---------------------------------------------------------------------------

func TestPublishGeoIP_NilDB(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	d := New(cfg, nil, nil, "")
	d.geoipDB = nil
	// Should not panic. No mmdb files, so OpenFresh returns nil.
	d.publishGeoIP()
	if d.geoipDB != nil {
		t.Error("geoipDB should remain nil when no DB files exist")
	}
}

// ---------------------------------------------------------------------------
// doGeoIPUpdate — exercises with empty credentials (returns nil results)
// ---------------------------------------------------------------------------

func TestDoGeoIPUpdate_EmptyCredentials(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	d := New(cfg, nil, nil, "")
	prev := getGeoIPDB()
	// With no credentials there is nothing to download and nothing to create.
	d.doGeoIPUpdate()
	if _, err := os.Stat(filepath.Join(cfg.StatePath, "geoip")); !os.IsNotExist(err) {
		t.Fatalf("geoip dir after an update with no credentials: err = %v, want it absent", err)
	}
	if getGeoIPDB() != prev {
		t.Fatal("an update with no credentials replaced the GeoIP database")
	}
}

// ---------------------------------------------------------------------------
// doSignatureUpdate handles a failed download without reloading rules.
// ---------------------------------------------------------------------------

func TestDoSignatureUpdate_DownloadFailure(t *testing.T) {
	cfg := &config.Config{}
	cfg.Signatures.RulesDir = t.TempDir()
	cfg.Signatures.UpdateURL = "https://updates.example.com/rules.yaml"
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signatures.SigningKey = hex.EncodeToString(publicKey)
	d := New(cfg, nil, nil, "")
	requests := failUpdateRequests(t, http.MethodGet)
	// The download fails: no rule file lands and no reload follows, so the
	// daemon raises nothing.
	d.doSignatureUpdate()
	if got := requests.Load(); got != 1 {
		t.Fatalf("download attempts = %d, want 1", got)
	}
	if entries, err := os.ReadDir(cfg.Signatures.RulesDir); err != nil || len(entries) != 0 {
		t.Fatalf("rules dir after a failed update = %v, %v; want empty", entries, err)
	}
	if n := len(d.alertCh); n != 0 {
		t.Fatalf("failed update queued %d findings, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// doForgeUpdate — exercises with nil yara scanner (early return)
// ---------------------------------------------------------------------------

func TestDoForgeUpdate_NilYaraScanner(t *testing.T) {
	cfg := &config.Config{}
	cfg.Signatures.RulesDir = t.TempDir()
	d := New(cfg, nil, nil, "")
	// With no YARA backend, or with one and no reachable feed, nothing is
	// written and nothing is raised.
	d.doForgeUpdate()
	if entries, err := os.ReadDir(cfg.Signatures.RulesDir); err != nil || len(entries) != 0 {
		t.Fatalf("rules dir after doForgeUpdate = %v, %v; want empty", entries, err)
	}
	if n := len(d.alertCh); n != 0 {
		t.Fatalf("doForgeUpdate queued %d findings, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// reloadSignatures — exercises with nil global scanners
// ---------------------------------------------------------------------------

func TestReloadSignatures_NilGlobals(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	if yamlRuleCount() != 0 {
		t.Fatalf("test needs no YAML scanner loaded, have %d rules", yamlRuleCount())
	}
	// A reload that leaves realtime scanning with no rules says so, once.
	d.reloadSignatures()
	select {
	case f := <-d.alertCh:
		if f.Check != "realtime_rules_missing" || f.Severity != alert.High || !strings.Contains(f.Message, "no YAML rules") {
			t.Fatalf("finding = %+v, want a High realtime_rules_missing naming YAML", f)
		}
	default:
		t.Fatal("reload with no rules raised no finding")
	}
	d.reloadSignatures()
	if n := len(d.alertCh); n != 0 {
		t.Fatalf("second reload repeated the finding %d times", n)
	}
}

// ---------------------------------------------------------------------------
// heartbeat — stops on signal
// ---------------------------------------------------------------------------

func TestHeartbeat_StopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.heartbeat()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// cloudflareRefreshLoop — stops on signal
// ---------------------------------------------------------------------------

func TestCloudflareRefreshLoop_StopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	cfg.Cloudflare.RefreshHours = 1
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.cloudflareRefreshLoop()
		close(done)
	}()

	// Close immediately — cloudflareRefreshLoop calls refreshCloudflareIPs
	// once on startup (which will fail since no internet/fwEngine), then
	// should exit when stopCh is closed.
	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cloudflareRefreshLoop did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// refreshCloudflareIPs — exercises with nil fwEngine
// ---------------------------------------------------------------------------

func TestRefreshCloudflareIPs_NilFWEngine(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	d := New(cfg, nil, nil, "")
	d.fwEngine = nil

	prevFetch := fetchCloudflareIPs
	fetchCloudflareIPs = func(context.Context) ([]string, []string, error) {
		return []string{"192.0.2.0/24"}, []string{"2001:db8::/32"}, nil
	}
	t.Cleanup(func() {
		fetchCloudflareIPs = prevFetch
		checks.SetCloudflareNets(nil)
	})

	// With no firewall engine the fetched ranges still guard auto-blocking
	// and are cached for the next start.
	d.refreshCloudflareIPs(context.Background())
	if !checks.IsCloudflareIP(net.ParseIP("192.0.2.9")) || !checks.IsCloudflareIP(net.ParseIP("2001:db8::9")) {
		t.Fatal("fetched ranges were not installed as the auto-block guard")
	}
	if checks.IsCloudflareIP(net.ParseIP("198.51.100.9")) {
		t.Fatal("an address outside the fetched ranges is treated as Cloudflare")
	}
	v4, v6 := firewall.LoadCFState(cfg.StatePath)
	if !slices.Equal(v4, []string{"192.0.2.0/24"}) || !slices.Equal(v6, []string{"2001:db8::/32"}) {
		t.Fatalf("cached ranges = %v / %v, want the fetched ones", v4, v6)
	}
}

// ---------------------------------------------------------------------------
// startPAMListener — exercises on macOS (fails gracefully)
// ---------------------------------------------------------------------------

func TestStartPAMListener_FailsGracefully(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	// On macOS, PAM listener uses unix socket which may not exist.
	d.startPAMListener()
	if d.pamListener != nil {
		close(d.stopCh)
		d.pamListener.Stop()
		d.wg.Wait()
	}

	status, ok := d.WatcherStatuses()["pamlistener"]
	if !ok {
		t.Fatal("startPAMListener must register pamlistener watcher state")
	}
	if status != (d.pamListener != nil) {
		t.Fatalf("pamlistener status = %v, listener present = %v", status, d.pamListener != nil)
	}
}

// ---------------------------------------------------------------------------
// startFileMonitor — exercises on macOS (fails gracefully)
// ---------------------------------------------------------------------------

func TestStartFileMonitor_FailsGracefully(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.startFileMonitor()

	d.watcherMu.Lock()
	attached, recorded := d.watcherStatus["fanotify"]
	d.watcherMu.Unlock()
	if !recorded {
		t.Fatal("startFileMonitor recorded no fanotify watcher state")
	}
	if attached != (d.fileMonitor != nil) || d.FanotifyActive() != attached {
		t.Fatalf("fanotify status = %v, FanotifyActive = %v, monitor present = %v", attached, d.FanotifyActive(), d.fileMonitor != nil)
	}

	if d.fileMonitor == nil {
		// No fanotify here (macOS, or a kernel or permission that refuses it):
		// the daemon degrades and reports the watcher detached.
		return
	}

	// Where fanotify does work the monitor really starts, and this test used to
	// walk away from it. Its goroutines then outlived the test and kept reading
	// package state that later tests repoint -- the source of this package's
	// order-dependent failures and data races under -race. Owning the shutdown
	// keeps the rest of the run deterministic.
	d.fileMonitor.Stop()
	d.wg.Wait()
}

// ---------------------------------------------------------------------------
// startSpoolWatcher — enabled but on macOS (fails gracefully)
// ---------------------------------------------------------------------------

func TestStartSpoolWatcher_EnabledOnMacOS(t *testing.T) {
	cfg := &config.Config{}
	cfg.EmailAV.Enabled = true
	cfg.EmailAV.ClamdSocket = "/nonexistent/clamd.sock"
	d := New(cfg, nil, nil, "")
	d.startSpoolWatcher()
	status, ok := d.QueueStatuses()["email_av.scans"]
	if !ok || status.Status != "ok" || !status.CapacityUnavailable || status.Depth != 0 || status.InFlight != 0 || status.DroppedTotal != 0 {
		t.Fatalf("email AV queue health was not published: found=%v status=%+v", ok, status)
	}
	if d.emailClamd == nil || d.emailClamd.Socket() != cfg.EmailAV.ClamdSocket {
		t.Error("the Web UI has no running ClamAV scanner to ask")
	}
	// On macOS, NewSpoolWatcher returns error. Should not panic.
	if d.getSpoolWatcher() != nil {
		t.Error("spoolWatcher should be nil on macOS")
	}
}

// ---------------------------------------------------------------------------
// startForwarderWatcher — exercises on macOS (fails gracefully)
// ---------------------------------------------------------------------------

func TestStartForwarderWatcher_FailsGracefully(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.startForwarderWatcher()
	// On macOS, NewForwarderWatcher returns error. Should not panic.
	if d.forwarderWatcher != nil {
		t.Error("forwarderWatcher should be nil on macOS")
	}
}

// ---------------------------------------------------------------------------
// startLogWatchers — exercises with no log files present
// ---------------------------------------------------------------------------

func TestStartLogWatchers_NoLogFilesPresent(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	// On macOS, none of the Linux log paths exist.
	d.startLogWatchers()
	// All watchers should be empty because no log files exist on macOS.
	d.logWatchersMu.Lock()
	count := len(d.logWatchers)
	d.logWatchersMu.Unlock()
	if got := d.LogWatcherCount(); got != count {
		t.Errorf("LogWatcherCount() = %d, want %d", got, count)
	}
	// Clean up: stop any watchers that were created.
	close(d.stopCh)
	d.logWatchersMu.Lock()
	watchers := d.logWatchers
	d.logWatchersMu.Unlock()
	// A watcher exists only for a log that is on disk: a missing log gets
	// none, on any host.
	seen := make(map[string]bool)
	for _, w := range watchers {
		if _, err := os.Stat(w.path); err != nil {
			t.Errorf("watcher started for a log that is not there: %s (%v)", w.path, err)
		}
		if seen[w.path] {
			t.Errorf("two watchers started for %s", w.path)
		}
		seen[w.path] = true
	}
	for _, w := range watchers {
		w.Stop()
	}
	d.wg.Wait()
}

// ---------------------------------------------------------------------------
// runPeriodicChecks — exercises with temp state store
// ---------------------------------------------------------------------------

func TestRunPeriodicChecks_IntegrityFailPath(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{StatePath: dir}
	// Set a BinaryHash so integrity.Verify actually checks and fails.
	cfg.Integrity.BinaryHash = "deadbeef"
	d := New(cfg, st, nil, "/nonexistent/binary")
	// integrity.Verify with a nonexistent binary path will fail.
	// runPeriodicChecks should send an integrity alert and return early
	// (before calling RunTier).
	d.runPeriodicChecks(checks.TierCritical)

	select {
	case f := <-d.alertCh:
		if f.Check != "integrity" {
			t.Errorf("expected integrity check, got %q", f.Check)
		}
		if f.Severity != alert.Critical {
			t.Errorf("expected Critical severity, got %v", f.Severity)
		}
	default:
		t.Error("integrity with bad hash should emit an alert")
	}
}

// ---------------------------------------------------------------------------
// alertDispatcher — exercises batch flush on stop
// ---------------------------------------------------------------------------

func TestAlertDispatcher_FlushesOnStop(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{}
	d := New(cfg, st, nil, "")
	d.wg.Add(1)

	// Pre-load a finding into the channel before starting the dispatcher.
	d.alertCh <- alert.Finding{
		Severity:  alert.High,
		Check:     "test_flush",
		Message:   "flush test",
		Timestamp: time.Now(),
	}

	go d.alertDispatcher()

	// Give dispatcher time to pick up the finding.
	time.Sleep(50 * time.Millisecond)

	// Signal stop — should flush the batch.
	close(d.stopCh)

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(35 * time.Second):
		t.Fatal("alertDispatcher did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// challengeEscalator — stops on signal
// ---------------------------------------------------------------------------

func TestChallengeEscalator_StopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.challengeEscalator()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("challengeEscalator did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// retryLogWatcher — stops on signal before finding a file
// ---------------------------------------------------------------------------

func TestRetryLogWatcher_StopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.retryLogWatcher("/nonexistent/path/that/will/never/appear.log", func(string, *config.Config) []alert.Finding {
			return nil
		})
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("retryLogWatcher did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// signatureUpdater — stops on signal (with URL configured)
// ---------------------------------------------------------------------------

func TestSignatureUpdater_StopsOnSignalWithURL(t *testing.T) {
	cfg := &config.Config{}
	cfg.Signatures.UpdateURL = "http://localhost:1/nonexistent"
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.signatureUpdater()
		close(done)
	}()

	// Close immediately — should exit during the 5-minute wait.
	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("signatureUpdater did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// geoipUpdater — stops on signal (with credentials configured)
// ---------------------------------------------------------------------------

func TestGeoipUpdater_StopsOnSignalWithCredentials(t *testing.T) {
	cfg := &config.Config{}
	cfg.GeoIP.AccountID = "test"
	cfg.GeoIP.LicenseKey = "test"
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.geoipUpdater()
		close(done)
	}()

	// Close immediately — should exit during the initial 5-minute wait.
	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("geoipUpdater did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// deployConfigs — exercises on macOS (no /usr/local/cpanel)
// ---------------------------------------------------------------------------

func TestDeployConfigs_NoCPanel(t *testing.T) {
	_, cpanelErr := os.Stat("/usr/local/cpanel")
	_, appsErr := os.Stat("/var/cpanel/apps")
	hadApps := appsErr == nil

	deployConfigs()

	if cpanelErr == nil {
		// A cPanel host: the WHM AppConfig is in place after a deploy.
		if _, err := os.Stat("/var/cpanel/apps/csm.conf"); err != nil {
			t.Errorf("WHM AppConfig missing on a cPanel host: %v", err)
		}
		return
	}
	// Without cPanel the WHM plugin is not deployed and its directories are
	// not created.
	if _, err := os.Stat("/usr/local/cpanel"); !os.IsNotExist(err) {
		t.Errorf("deployConfigs created /usr/local/cpanel (stat err = %v)", err)
	}
	if _, err := os.Stat("/var/cpanel/apps/csm.conf"); !os.IsNotExist(err) {
		t.Errorf("deployConfigs wrote the WHM AppConfig without cPanel (stat err = %v)", err)
	}
	if _, err := os.Stat("/var/cpanel/apps"); !hadApps && !os.IsNotExist(err) {
		t.Errorf("deployConfigs created /var/cpanel/apps without cPanel (stat err = %v)", err)
	}
}

// ---------------------------------------------------------------------------
// syncEmailAVWebState — exercises with both nil and non-nil values
// ---------------------------------------------------------------------------

func TestSyncEmailAVWebState_BothNil(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	d.webServer = nil
	d.emailQuarantine = nil
	// Should return immediately without panic.
	d.syncEmailAVWebState()
}

// ---------------------------------------------------------------------------
// startWebUI — enabled but with nil store (error path)
// ---------------------------------------------------------------------------

func TestStartWebUI_EnabledNilStore(t *testing.T) {
	// The generated certificate goes under the state path, not the working
	// directory.
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.WebUI.Enabled = true
	cfg.WebUI.Listen = "127.0.0.1:0"
	d := New(cfg, nil, nil, "")
	d.startWebUI()
	// A nil state store is tolerated: the server is built and serving.
	if d.webServer == nil {
		t.Fatal("startWebUI left no web server with the Web UI enabled")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.webServer.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("web server goroutine did not end after Shutdown")
	}
}

// ---------------------------------------------------------------------------
// startChallengeServer — enabled with fwEngine (validates full path)
// ---------------------------------------------------------------------------

func TestStartChallengeServer_EnabledNoFWEngine(t *testing.T) {
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	d := New(cfg, nil, nil, "")
	d.fwEngine = nil
	d.startChallengeServer()
	if d.challengeServer != nil {
		t.Error("challengeServer should be nil when fwEngine is nil")
	}
	if d.ipList != nil {
		t.Error("ipList should be nil when fwEngine is nil")
	}
}

// The main firewall opens the challenge port because the gate narrows it. When
// the gate cannot be installed the listener must stay down, not be left open to
// everyone, and nothing may be routed to a challenge no visitor can reach.
func TestStartChallengeServerNeedsItsPortGate(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Challenge.Enabled = true
	cfg.Challenge.PortGate.Enabled = true
	cfg.Challenge.ListenAddr = "0.0.0.0"
	// The gate refuses port 0 before touching the kernel; a listener takes it.
	cfg.Challenge.ListenPort = 0
	d := New(cfg, nil, nil, "")
	d.fwEngine = &firewall.Engine{}
	d.startChallengeServer()
	if d.challengeServer != nil {
		d.challengeServer.Shutdown()
		d.wg.Wait()
		t.Error("challenge listener started without its port gate")
	}
	if d.ipList != nil || checks.GetChallengeIPList() != nil || alert.ChallengedIPFunc != nil {
		t.Error("challenge routing active without a listener")
	}
}

// ---------------------------------------------------------------------------
// DroppedAlerts — channel full drops are counted
// ---------------------------------------------------------------------------

func TestRunPeriodicChecks_ChannelFullDrop(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{StatePath: dir}
	// Set a BinaryHash so integrity.Verify fails (nonexistent binary).
	// This avoids proceeding to RunTier which would need a full store.
	cfg.Integrity.BinaryHash = "deadbeef"
	d := New(cfg, st, nil, "/nonexistent/binary")

	// Fill the alert channel completely.
	for i := 0; i < cap(d.alertCh); i++ {
		d.alertCh <- alert.Finding{Check: "filler"}
	}

	// Running periodic checks when channel is full should increment droppedAlerts
	// because the integrity alert can't be sent.
	before := d.DroppedAlerts()
	d.runPeriodicChecks(checks.TierCritical)
	after := d.DroppedAlerts()

	if after <= before {
		t.Errorf("droppedAlerts should increase when channel is full: %d -> %d", before, after)
	}
}

// ---------------------------------------------------------------------------
// filterUnsuppressedFindings — exercises with real state.Store
// ---------------------------------------------------------------------------

func TestFilterUnsuppressedFindings_EmptySuppressions(t *testing.T) {
	findings := []alert.Finding{
		{Check: "test", Message: "msg1"},
		{Check: "test", Message: "msg2"},
	}
	got := filterUnsuppressedFindings(nil, findings, nil)
	if len(got) != 2 {
		t.Errorf("empty suppressions should pass all findings through, got %d", len(got))
	}
}

// ---------------------------------------------------------------------------
// emailQuarantineCleanup — exercises stop path
// ---------------------------------------------------------------------------

func TestEmailQuarantineCleanup_NilQuarantineStopsOnSignal(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	d.emailQuarantine = nil
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.emailQuarantineCleanup()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("emailQuarantineCleanup did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// setSpoolWatcher — exercises with webServer nil (syncEmailAV branch)
// ---------------------------------------------------------------------------

func TestSetSpoolWatcher_TriggersSync(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	sw := &SpoolWatcher{}
	// setSpoolWatcher calls syncEmailAVWebState internally.
	// With nil webServer/quarantine, should not panic.
	d.setSpoolWatcher(sw)
	if got := d.getSpoolWatcher(); got != sw {
		t.Error("setSpoolWatcher did not store the watcher")
	}
}

// ---------------------------------------------------------------------------
// deepScanner stops with the file monitor attached
// ---------------------------------------------------------------------------

func TestDeepScanner_StopsOnSignalWithFileMonitor(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.DeepScanIntervalMin = 60
	d := New(cfg, nil, nil, "")
	d.fileMonitor = &FileMonitor{}
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.deepScanner()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deepScanner with fileMonitor did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// DroppedAlerts — exercises atomic safety under concurrent adds
// ---------------------------------------------------------------------------

func TestDroppedAlerts_IncrementAndRead(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	atomic.AddInt64(&d.droppedAlerts, 3)
	atomic.AddInt64(&d.droppedAlerts, 7)
	if got := d.DroppedAlerts(); got != 10 {
		t.Errorf("DroppedAlerts() = %d, want 10", got)
	}
}

// ---------------------------------------------------------------------------
// startFirewall — enabled but without valid nftables (exercises error path)
// ---------------------------------------------------------------------------

func TestStartFirewall_EnabledFailsGracefully(t *testing.T) {
	cfg := &config.Config{}
	cfg.Firewall = firewall.DefaultConfig()
	cfg.Firewall.Enabled = true
	cfg.StatePath = t.TempDir()
	d := New(cfg, nil, nil, "")
	t.Cleanup(d.fwJournal.close)
	attempts := 0
	d.startFirewallUsing(firewallStartupOps{
		newEngine: func(*firewall.FirewallConfig, string, firewall.StateStore) (*firewall.Engine, error) {
			attempts++
			return nil, os.ErrPermission
		},
		delays: []time.Duration{0, 0},
	})
	if attempts != 3 || d.fwEngine != nil || d.fwStartupError == "" {
		t.Fatalf("failed firewall startup was not bounded and retained: attempts=%d error=%q", attempts, d.fwStartupError)
	}

}

// ---------------------------------------------------------------------------
// geoipUpdater — custom update interval parsing
// ---------------------------------------------------------------------------

func TestGeoipUpdater_CustomIntervalStopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	cfg.GeoIP.AccountID = "test"
	cfg.GeoIP.LicenseKey = "test"
	cfg.GeoIP.UpdateInterval = "2h"
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.geoipUpdater()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("geoipUpdater with custom interval did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// signatureUpdater — custom intervals parsed correctly
// ---------------------------------------------------------------------------

func TestSignatureUpdater_CustomIntervalsStopsOnSignal(t *testing.T) {
	cfg := &config.Config{}
	cfg.Signatures.UpdateURL = "http://localhost:1/test"
	cfg.Signatures.UpdateInterval = "2h"
	cfg.Signatures.YaraForge.UpdateInterval = "48h"
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.signatureUpdater()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("signatureUpdater with custom intervals did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// watchdogNotifier — exercises with valid env but stopCh
// ---------------------------------------------------------------------------

func TestWatchdogNotifier_NegativeUsecExits(t *testing.T) {
	captureWatchdogEnv(t, "-100", "/tmp/test-socket")

	d := New(&config.Config{}, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.watchdogNotifier()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdogNotifier should exit when WATCHDOG_USEC is negative")
	}
}

// ---------------------------------------------------------------------------
// watchdogNotifier — small usec triggers minimum interval
// ---------------------------------------------------------------------------

func TestWatchdogNotifier_SmallUsecUsesMinInterval(t *testing.T) {
	// 2 seconds in microseconds; half is 1s which is under the 10s minimum.
	captureWatchdogEnv(t, "2000000", "/tmp/nonexistent-wd-min")

	d := New(&config.Config{}, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.watchdogNotifier()
		close(done)
	}()

	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("watchdogNotifier with small usec did not exit within timeout")
	}
}

// ---------------------------------------------------------------------------
// dispatchBatch — perf findings skipped from alertCh
// ---------------------------------------------------------------------------

func TestDispatchBatch_PerfFindingsSkipped(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{}
	d := New(cfg, st, nil, "")

	findings := []alert.Finding{
		{
			Severity:  alert.Warning,
			Check:     "perf_disk_usage",
			Message:   "disk usage warning",
			Timestamp: time.Now(),
		},
		{
			Severity:  alert.High,
			Check:     "real_check",
			Message:   "real alert",
			Timestamp: time.Now(),
		},
	}

	d.dispatchBatch(findings)
	// Verify the findings were processed (stored in state).
	second := st.FilterNew(findings)
	// Both should be seen now.
	if len(second) != 0 {
		t.Errorf("findings should be stored after dispatch, got %d new", len(second))
	}
}

// ---------------------------------------------------------------------------
// runPeriodicChecks — integrity fail with valid hash mismatch
// ---------------------------------------------------------------------------

func TestRunPeriodicChecks_HashMismatch(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Use a real binary but set a wrong hash to trigger hash mismatch.
	cfg := &config.Config{StatePath: dir}
	cfg.Integrity.BinaryHash = "wrong_hash_value_here"
	d := New(cfg, st, nil, os.Args[0])
	d.runPeriodicChecks(checks.TierCritical)

	select {
	case f := <-d.alertCh:
		if f.Check != "integrity" {
			t.Errorf("expected integrity check, got %q", f.Check)
		}
	default:
		t.Error("hash mismatch should emit integrity alert")
	}
}

// ---------------------------------------------------------------------------
// startLogWatchers — exercises with PHPShield enabled
// ---------------------------------------------------------------------------

func TestStartLogWatchers_PHPShieldEnabledMissingScriptMarksWatcherDown(t *testing.T) {
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	panel := platform.PanelNone
	webServer := platform.WSNone
	if !platform.SetOverrides(platform.Overrides{Panel: &panel, WebServer: &webServer}) {
		t.Fatal("platform override must install before Detect")
	}

	oldStat := phpShieldStat
	phpShieldStat = func(path string) (os.FileInfo, error) {
		if path != phpShieldScriptPath {
			t.Fatalf("phpShieldInstalled checked %q, want %q", path, phpShieldScriptPath)
		}
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { phpShieldStat = oldStat })

	cfg := &config.Config{}
	cfg.PHPShield.Enabled = true
	d := New(cfg, nil, nil, "")
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	d.startLogWatchers()

	statuses := d.WatcherStatuses()
	if attached, ok := statuses["php_shield"]; !ok || attached {
		t.Fatalf("php_shield watcher status = %v (present=%v), want present and detached", attached, ok)
	}

	close(d.stopCh)
	d.wg.Wait()
}

type phpEventTestTimeout struct{}

func (phpEventTestTimeout) Error() string   { return "timeout" }
func (phpEventTestTimeout) Timeout() bool   { return true }
func (phpEventTestTimeout) Temporary() bool { return true }

type idlePHPEventListener struct{}

func (*idlePHPEventListener) Read([]byte) (int, error) {
	time.Sleep(time.Millisecond)
	return 0, phpEventTestTimeout{}
}
func (*idlePHPEventListener) SetReadDeadline(time.Time) error { return nil }
func (*idlePHPEventListener) Close() error                    { return nil }

func TestStartLogWatchers_PHPShieldInstalledWatchesEventSocket(t *testing.T) {
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	panel := platform.PanelNone
	webServer := platform.WSNone
	if !platform.SetOverrides(platform.Overrides{Panel: &panel, WebServer: &webServer}) {
		t.Fatal("platform override must install before Detect")
	}

	oldSocket := phpEventsSocketPath
	oldListener := phpShieldEventListener
	oldStat := phpShieldStat
	phpEventsSocketPath = filepath.Join(t.TempDir(), "events.sock")
	phpShieldEventListener = func(string) (phpEventPacketListener, error) {
		return &idlePHPEventListener{}, nil
	}
	phpShieldStat = func(string) (os.FileInfo, error) {
		return os.Stat(os.Args[0])
	}
	t.Cleanup(func() {
		phpEventsSocketPath = oldSocket
		phpShieldEventListener = oldListener
		phpShieldStat = oldStat
	})

	cfg := &config.Config{}
	cfg.PHPShield.Enabled = true
	d := New(cfg, nil, nil, "")
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	d.startLogWatchers()

	deadline := time.Now().Add(time.Second)
	for {
		statuses := d.WatcherStatuses()
		if attached, ok := statuses["php_shield"]; ok && attached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("php_shield watcher did not attach: %v", statuses)
		}
		time.Sleep(time.Millisecond)
	}

	close(d.stopCh)
	d.wg.Wait()
}

// ---------------------------------------------------------------------------
// registerWHMPlugin — nonexistent conf path (binary doesn't exist)
// ---------------------------------------------------------------------------

func TestRegisterWHMPlugin_NonexistentConf(t *testing.T) {
	err := registerWHMPlugin("/tmp/nonexistent_csm_conf_" + t.Name())
	if err == nil {
		t.Error("expected error when register_appconfig binary is missing")
	}
}

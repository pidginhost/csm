package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func TestHandleBaselineNeedsConfirmWhenHistoryExists(t *testing.T) {
	d := newDaemonForListener(t)
	// Seed history so the confirm gate triggers. Short-circuit
	// happens before checks.RunAll, so this test stays safe.
	seedHistoryForBaselineTest(t, d, 3)

	listener := &ControlListener{d: d}
	argsJSON, _ := json.Marshal(control.BaselineArgs{Confirm: false})
	raw, err := listener.handleBaseline(argsJSON)
	if err != nil {
		t.Fatalf("handleBaseline: %v", err)
	}
	r := raw.(control.BaselineResult)
	if !r.NeedsConfirm {
		t.Fatalf("NeedsConfirm=false; expected true when history count > 0 and Confirm=false")
	}
	if r.HistoryCleared != 3 {
		t.Errorf("HistoryCleared=%d; want 3 (count that WOULD be cleared)", r.HistoryCleared)
	}
}

// runBaselineScan takes a baseline whose scan is scan. The daemon of the test
// has no binary to sign, so the handler always ends with that error.
func runBaselineScan(t *testing.T, d *Daemon, scan func(*state.Store) []alert.Finding) {
	t.Helper()
	previous := baselineScan
	t.Cleanup(func() { baselineScan = previous })
	baselineScan = func(_ *config.Config, st *state.Store) ([]alert.Finding, []string) {
		if !st.Baselining() {
			t.Error("the baseline scan waits out check intervals")
		}
		return scan(st), nil
	}
	if _, err := (&ControlListener{d: d}).handleBaseline(nil); err == nil || !strings.Contains(err.Error(), "hashing binary") {
		t.Fatalf("handleBaseline: %v", err)
	}
}

func TestHandleBaselineRecordsReferencesAgain(t *testing.T) {
	d := newDaemonForListener(t)
	d.binaryPath = filepath.Join(t.TempDir(), "missing")
	d.store.SetRaw("_shadow_hash", "old")
	d.store.SetRaw("_sshd_config_hash", "old")
	runBaselineScan(t, d, func(st *state.Store) []alert.Finding {
		if _, ok := st.GetRaw("_shadow_hash"); ok {
			t.Error("the baseline scan compares with the state from before it")
		}
		st.SetRaw("_shadow_hash", "new")
		return nil
	})
	for key, want := range map[string]string{"_shadow_hash": "new", "_sshd_config_hash": "old"} {
		if got, _ := d.store.GetRaw(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestHandleBaselinePanicKeepsReferences(t *testing.T) {
	d := newDaemonForListener(t)
	d.store.SetRaw("_shadow_hash", "old")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the scan did not panic")
			}
		}()
		runBaselineScan(t, d, func(st *state.Store) []alert.Finding {
			st.SetRaw("_shadow_hash", "new")
			panic("scan")
		})
	}()
	if got, _ := d.store.GetRaw("_shadow_hash"); got != "old" {
		t.Errorf("reference after a failed baseline = %q, want the earlier one", got)
	}
}

func TestPublishSignedBaselineConfigCarriesConfdPolicy(t *testing.T) {
	config.SetActive(nil)
	t.Cleanup(func() { config.SetActive(nil) })

	live := &config.Config{Hostname: "live.example.com"}
	live.ConfD.IntegrityExempt = []string{"old-runtime.yaml"}
	signed := &config.Config{}
	signed.Integrity.BinaryHash = "sha256:binary"
	signed.Integrity.ConfigHash = "sha256:config"
	signed.Integrity.ConfdHash = "sha256:confd"
	signed.ConfD.IntegrityExempt = []string{"new-runtime.yaml"}

	publishSignedBaselineConfig(live, signed)
	got := config.Active()
	if got == nil {
		t.Fatal("signed config was not published")
	}
	if got == live {
		t.Fatal("baseline resync mutated the live config instead of publishing a copy")
	}
	if got.Hostname != live.Hostname {
		t.Fatalf("live policy changed: hostname = %q", got.Hostname)
	}
	if got.Integrity != signed.Integrity {
		t.Fatalf("integrity = %+v, want %+v", got.Integrity, signed.Integrity)
	}
	if !reflect.DeepEqual(got.ConfD, signed.ConfD) {
		t.Fatalf("confd policy = %+v, want %+v", got.ConfD, signed.ConfD)
	}
	if !reflect.DeepEqual(live.ConfD.IntegrityExempt, []string{"old-runtime.yaml"}) {
		t.Fatalf("original live config was mutated: %v", live.ConfD.IntegrityExempt)
	}
}

// TestHandleBaselineRunsWhenConfirmed would need to drive checks.RunAll
// to completion, which fans out real host scans (processes, /proc, etc.)
// and hangs a unit test for several minutes. See the similar rationale
// for tier.run tests in control_handlers_test.go (around the
// newListenerForFuzz comment). Behaviour verified by code inspection
// and by the end-of-phase e2e smoke run.

// seedHistoryForBaselineTest plumbs a bbolt store.Global() for the test
// and appends n findings so HistoryCount() returns n. newDaemonForListener
// only wires up the in-memory state.Store; the confirm gate reads from
// store.Global(), so we open a dedicated bbolt DB under t.TempDir and
// register it for the duration of the test.
func seedHistoryForBaselineTest(t *testing.T, d *Daemon, n int) {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = db.Close()
	})

	findings := make([]alert.Finding, n)
	for i := range findings {
		findings[i] = alert.Finding{
			Severity: alert.Warning,
			Check:    "test",
			Message:  "seeded",
		}
	}
	d.store.AppendHistory(findings)
}

func TestHandleBaselineIsolatesLiveUpdates(t *testing.T) {
	d := newDaemonForListener(t)
	d.binaryPath = filepath.Join(t.TempDir(), "missing")
	d.store.SetRaw("_kmod:existing", "baseline")
	d.store.SetRaw("_shadow_hash", "old")
	f := alert.Finding{Check: "live", Message: "concurrent observation"}
	runBaselineScan(t, d, func(st *state.Store) []alert.Finding {
		if checks.ForceAll {
			t.Error("baseline changed live scan throttles")
		}
		if got, _ := d.store.GetRaw("_shadow_hash"); got != "old" {
			t.Error("live scan lost its reference")
		}
		d.store.SetRaw("_kmod:concurrent", "new")
		d.store.SetRaw("_shadow_hash", "live")
		d.store.Update([]alert.Finding{f})
		st.SetRaw("_kmod_baseline_set", "true")
		st.SetRaw("_shadow_hash", "stale")
		return nil
	})
	for key, want := range map[string]string{"_shadow_hash": "live", "_kmod:concurrent": "new", "_kmod:existing": ""} {
		if got, _ := d.store.GetRaw(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if _, ok := d.store.EntryForKey(f.Key()); !ok {
		t.Error("live alert state lost")
	}
}

// A SIGHUP that applies a new setting while the baseline scans must stay live
// after the baseline signs the file.
func TestHandleBaselineKeepsSettingsReloadedDuringItsScan(t *testing.T) {
	d := newDaemonForListener(t)
	dir := t.TempDir()
	d.binaryPath = filepath.Join(dir, "csm")
	if err := os.WriteFile(d.binaryPath, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "csm.yaml")
	body := "hostname: host.example.com\nalerts:\n  email:\n    enabled: false\nthresholds:\n  mail_queue_warn: 111\n  mail_queue_crit: 900\ninfra_ips:\n  - 192.0.2.1\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := integrity.SignConfigFilePreserving(cfgPath, "", "sha256:old"); err != nil {
		t.Fatal(err)
	}
	live, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	live.ConfigFile = cfgPath
	d.cfg = live
	config.SetActive(live)

	previous := baselineScan
	t.Cleanup(func() { baselineScan = previous })
	baselineScan = func(*config.Config, *state.Store) ([]alert.Finding, []string) {
		data, readErr := os.ReadFile(cfgPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if writeErr := os.WriteFile(cfgPath, []byte(strings.Replace(string(data), "mail_queue_warn: 111", "mail_queue_warn: 222", 1)), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		d.reloadConfig()
		if got := d.currentCfg().Thresholds.MailQueueWarn; got != 222 {
			t.Fatalf("setup: the reload left mail_queue_warn at %d", got)
		}
		return nil, nil
	}
	if _, baselineErr := (&ControlListener{d: d}).handleBaseline(nil); baselineErr != nil {
		t.Fatal(baselineErr)
	}
	disk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	got := d.currentCfg()
	if got.Integrity != disk.Integrity {
		t.Errorf("live integrity %+v differs from disk %+v", got.Integrity, disk.Integrity)
	}
	if got.Thresholds.MailQueueWarn != 222 || disk.Thresholds.MailQueueWarn != 222 {
		t.Errorf("mail_queue_warn live=%d disk=%d, want 222 in both", got.Thresholds.MailQueueWarn, disk.Thresholds.MailQueueWarn)
	}
}

// The baseline must not sign csm.yaml while another writer holds the lock.
func TestHandleBaselineSignsUnderConfigWriteLock(t *testing.T) {
	d := newDaemonForListener(t)
	dir := t.TempDir()
	d.binaryPath = filepath.Join(dir, "csm")
	cfgPath := filepath.Join(dir, "csm.yaml")
	for p, b := range map[string]string{d.binaryPath: "binary", cfgPath: "hostname: host.example.com\n"} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	live := &config.Config{ConfigFile: cfgPath}
	d.cfg = live
	config.SetActive(live)
	previous := baselineScan
	t.Cleanup(func() { baselineScan = previous })
	baselineScan = func(*config.Config, *state.Store) ([]alert.Finding, []string) { return nil, nil }

	mu := integrity.ConfigWriteMutex()
	mu.Lock()
	done := make(chan error, 1)
	go func() { _, err := (&ControlListener{d: d}).handleBaseline(nil); done <- err }()
	select {
	case err := <-done:
		mu.Unlock()
		t.Fatalf("baseline signed the config while another writer held the lock (err=%v)", err)
	case <-time.After(2 * time.Second):
		mu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

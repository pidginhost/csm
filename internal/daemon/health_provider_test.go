package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/config"
)

func TestBlocklistSize_NilEngineReturnsZero(t *testing.T) {
	d := &Daemon{}
	if got := d.BlocklistSize(); got != 0 {
		t.Errorf("BlocklistSize with nil fwEngine = %d, want 0", got)
	}
}

type fakeBPFEnforcer struct {
	bpf.Backend
	active     bool
	reconciles int
}

func (f *fakeBPFEnforcer) reconcileEnforcement()   { f.reconciles++ }
func (f *fakeBPFEnforcer) enforcementActive() bool { return f.active }

func TestBPFEnforcementActiveRequiresBPFConnectionBackend(t *testing.T) {
	cfg := &config.Config{}
	cfg.BPFEnforcement.Enabled = true
	cfg.BPFEnforcement.DirectSMTPEgress = true
	d := &Daemon{cfg: cfg}
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prev) })

	d.adoptBPFEnforcer(newConnectionPoller(cfg, nil))
	if d.BPFEnforcementActive() {
		t.Fatal("legacy runtime backend must not report BPF enforcement active")
	}

	tracker := &fakeBPFEnforcer{}
	d.adoptBPFEnforcer(tracker)
	if d.BPFEnforcementActive() {
		t.Fatal("enabled gate without an installed kernel policy must not report active")
	}
	tracker.active = true
	if !d.BPFEnforcementActive() {
		t.Fatal("BPF runtime backend with an installed policy should report active")
	}
}

func TestReloadReconcilesBPFEnforcement(t *testing.T) {
	prev := config.Active()
	config.SetActive(&config.Config{})
	t.Cleanup(func() { config.SetActive(prev) })
	tracker := &fakeBPFEnforcer{}
	d := &Daemon{}
	d.adoptBPFEnforcer(tracker)
	if tracker.reconciles != 1 {
		t.Fatalf("policy reconciles after start = %d, want 1", tracker.reconciles)
	}
	d.reconcileHotReloadables()
	if tracker.reconciles != 2 {
		t.Fatalf("policy reconciles after a reload = %d, want 2", tracker.reconciles)
	}
}

func TestAutomationStatusReportsChallengeMapError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "maps")
	d := &Daemon{cfg: &config.Config{}, ipList: challenge.NewIPList(filepath.Join(dir, "challenge_ips.txt"))}
	if got := d.AutomationStatus().ChallengeMapError; got != "" {
		t.Fatalf("current maps report %q", got)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.ipList.Add("203.0.113.5", "test", time.Hour)
	if d.AutomationStatus().ChallengeMapError == "" {
		t.Fatal("a failed map write is missing from the status")
	}
}

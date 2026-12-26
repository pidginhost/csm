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

func TestBPFEnforcementActiveRequiresBPFConnectionBackend(t *testing.T) {
	cfg := &config.Config{}
	cfg.BPFEnforcement.Enabled = true
	cfg.BPFEnforcement.DirectSMTPEgress = true
	d := &Daemon{cfg: cfg}
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() {
		config.SetActive(prev)
		bpf.SetActive("connection_tracker", bpf.BackendNone)
	})

	bpf.SetActive("connection_tracker", bpf.BackendLegacy)
	if d.BPFEnforcementActive() {
		t.Fatal("legacy runtime backend must not report BPF enforcement active")
	}

	bpf.SetActive("connection_tracker", bpf.BackendBPF)
	if !d.BPFEnforcementActive() {
		t.Fatal("BPF runtime backend with enabled gate should report active")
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

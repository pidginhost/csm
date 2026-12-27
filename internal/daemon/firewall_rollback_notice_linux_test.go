//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

const noticeBase = "hostname: host.example\ninfra_ips: [192.0.2.0/24]\n"

// noticeDaemon runs an engine on the settings of a config file with one
// drop-in, and returns a function that writes the main file.
func noticeDaemon(t *testing.T) (d *Daemon, write func(firewallYAML string)) {
	t.Helper()
	d, _, _, _, _ = setupFirewallDeadmanState(t)
	dir := t.TempDir()
	d.cfg.ConfigFile, d.cfg.ConfigDir = filepath.Join(dir, "csm.yaml"), filepath.Join(dir, "conf.d")
	if err := os.Mkdir(d.cfg.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(d.cfg.ConfigDir, "10-local.yaml"), "firewall:\n  udp_in: [53]\n")
	write = func(firewallYAML string) {
		writeTestFile(t, d.cfg.ConfigFile, noticeBase+"state_path: "+d.cfg.StatePath+"\nfirewall:\n"+firewallYAML)
	}
	write("  enabled: true\n  tcp_in: [22, 443]\n")
	running, err := loadEffectiveFirewallFromDisk(d.cfg.ConfigFile, d.cfg.ConfigDir, d.challengeGatePort)
	if err != nil {
		t.Fatal(err)
	}
	d.fwEngine, err = firewall.NewEngine(running, d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
	return d, write
}

func rollBackNotice(t *testing.T, d *Daemon) {
	t.Helper()
	confirmFile, rollbackFile, legacy := firewallRollbackFiles(d.cfg.StatePath)
	if err := applyFirewallDeadmanPrepared(confirmFile, rollbackFile, legacy, time.Hour,
		d.refreshFirewallFromDisk, d.restoreFirewallConfig, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if d.AutomationStatus().FirewallConfigDiffers {
		t.Fatal("reported a difference while the engine runs the file's settings")
	}
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if err := restoreFirewallRollback(confirmFile, rollbackFile, mustRead(t, confirmFile)); err != nil {
		t.Fatal(err)
	}
}

// After a rollback the rejected change is still in the config file. Status
// says so until the file matches the running settings again.
func TestRollbackReportsTheChangeLeftOnDisk(t *testing.T) {
	d, write := noticeDaemon(t)
	differs := func() bool { return d.AutomationStatus().FirewallConfigDiffers }

	write("  enabled: true\n  tcp_in: [443]\n")
	if differs() {
		t.Fatal("reported an edit nobody rolled back")
	}
	rollBackNotice(t, d)
	if !differs() {
		t.Fatal("the change left in the config file is not reported after its rollback")
	}

	write("  enabled: false\n  tcp_in: [22, 443]\n")
	if !differs() {
		t.Error("a file that turns the firewall off counts as matching")
	}
	write("  enabled: [\n")
	if !differs() {
		t.Error("a broken file counts as matching")
	}
	if err := os.Remove(d.cfg.ConfigFile); err != nil {
		t.Fatal(err)
	}
	if !differs() {
		t.Error("a missing file counts as matching")
	}

	write("  enabled: true\n  tcp_in: [22, 443] # put back\n")
	if differs() {
		t.Error("still reported after the file matches the running settings")
	}
	writeTestFile(t, filepath.Join(d.cfg.ConfigDir, "10-local.yaml"), "firewall:\n  udp_in: [53, 123]\n")
	if !differs() {
		t.Error("a drop-in that changes the settings is not noticed")
	}
}

// A window whose rollback happens at the next daemon start, from the saved
// configuration, leaves the same difference.
func TestStartupRollbackReportsTheChangeLeftOnDisk(t *testing.T) {
	d, write := noticeDaemon(t)
	confirmFile, rollbackFile, _ := firewallRollbackFiles(d.cfg.StatePath)
	raw, err := json.Marshal(d.fwEngine.Config())
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, firewallConfigSnapshotPath(rollbackFile), string(raw))
	writeTestFile(t, rollbackFile, "flush ruleset\n")
	writeTestFile(t, confirmFile, string(newFirewallConfirmMarker(time.Now().Add(-time.Minute))))
	write("  enabled: true\n  tcp_in: [443]\n")
	candidate, err := loadEffectiveFirewallFromDisk(d.cfg.ConfigFile, d.cfg.ConfigDir, d.challengeGatePort)
	if err != nil {
		t.Fatal(err)
	}
	d.fwEngine.SetConfig(candidate)

	d.recoverFirewallApplyConfirmed()
	if !d.AutomationStatus().FirewallConfigDiffers {
		t.Fatal("the change left in the config file is not reported after a rollback at startup")
	}
	write("  enabled: true\n  tcp_in: [22, 443]\n")
	if d.AutomationStatus().FirewallConfigDiffers {
		t.Error("the saved configuration does not match the file it came from")
	}
}

// A restart or apply-confirmed whose rules fail to apply puts the old
// settings back too.
func TestFailedApplyReportsTheChangeLeftOnDisk(t *testing.T) {
	d, write := noticeDaemon(t)
	write("  enabled: true\n  tcp_in: [443]\n")
	oldApply := applyFirewallEngine
	applyFirewallEngine = func(*Daemon) error { return errors.New("fixture apply failure") }
	t.Cleanup(func() { applyFirewallEngine = oldApply })
	c := &ControlListener{d: d}
	for name, run := range map[string]func(json.RawMessage) (any, error){
		"restart": c.handleFirewallRestart, "apply-confirmed": c.handleFirewallApplyConfirmed,
	} {
		d.fwRestored.Store(nil)
		if _, err := run(nil); err == nil {
			t.Fatalf("%s: a failed apply reported success", name)
		}
		if got := d.fwEngine.Config().TCPIn; len(got) != 2 {
			t.Fatalf("%s: running tcp_in = %v", name, got)
		}
		if !d.AutomationStatus().FirewallConfigDiffers {
			t.Errorf("%s: the change left in the config file is not reported", name)
		}
	}
}

func TestSMTPBlockNoticeAfterRollback(t *testing.T) {
	d, write := noticeDaemon(t)
	report := smtpReportDaemon(t, d.fwEngine.Config())
	d.store, d.alertCh = report.store, report.alertCh
	write("  enabled: true\n  smtp_block: true\n  smtp_allow_users: []\n")
	rollBackNotice(t, d)
	if len(d.alertCh) != 1 {
		t.Fatal("missing candidate warning")
	}
	<-d.alertCh
	if _, err := d.refreshFirewallFromDisk(); err != nil {
		t.Fatal(err)
	}
	if len(d.alertCh) != 1 {
		t.Fatal("a rolled-back restriction suppressed the next warning")
	}
}

func TestRollbackNoticeUsesGatedFirewallConfig(t *testing.T) {
	d, write := noticeDaemon(t)
	write("  enabled: true\n  tcp_in: [22, 443]\n  restricted_tcp: [8439]\n" +
		"challenge:\n  enabled: true\n  listen_addr: 192.0.2.10\n  listen_port: 8439\n  port_gate:\n    enabled: true\n")
	running, err := loadEffectiveFirewallFromDisk(d.cfg.ConfigFile, d.cfg.ConfigDir, d.challengeGatePort)
	if err != nil {
		t.Fatal(err)
	}
	d.restoreFirewallConfig(running)
	if d.firewallConfigDiffers() {
		t.Fatal("a challenge port with no installed gate was mistaken for a disk edit")
	}
}

func TestRollbackNoticeTracksEntireMainFile(t *testing.T) {
	d, write := noticeDaemon(t)
	prefix := "  enabled: true\n  #" + strings.Repeat("x", 1<<20) + "\n"
	write(prefix + "  tcp_in: [22, 443]\n")
	d.restoreFirewallConfig(d.fwEngine.Config())
	if d.firewallConfigDiffers() {
		t.Fatal("unchanged firewall reported as different")
	}
	write(prefix + "  tcp_in: [443]\n")
	if !d.firewallConfigDiffers() {
		t.Fatal("missed a change after a long comment in a valid configuration")
	}
}

func TestRollbackNoticeWithoutEngine(t *testing.T) {
	d, write := noticeDaemon(t)
	confirm, rollback, _ := firewallRollbackFiles(d.cfg.StatePath)
	if err := snapshotFirewallConfig(rollback, d.fwEngine.Config()); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, rollback, "flush ruleset\n")
	writeTestFile(t, confirm, string(newFirewallConfirmMarker(time.Now().Add(-time.Minute))))
	write("  enabled: true\n  tcp_in: [443]\n")
	d.fwEngine = nil // Startup failed but the kernel dump can still be restored.
	d.recoverFirewallApplyConfirmed()
	requirePathMissing(t, confirm)
	if status := d.AutomationStatus(); !status.FirewallConfigDiffers || status.FirewallManaged {
		t.Fatal("an unmanaged rollback must still warn about the file")
	}
	write("  enabled: true\n  tcp_in: [22, 443]\n")
	if d.AutomationStatus().FirewallConfigDiffers {
		t.Fatal("the file matches the restored snapshot again")
	}
}

func TestRollbackNoticeWhenRestartRefusesDiskSettings(t *testing.T) {
	d, write := noticeDaemon(t)
	write("  enabled: false\n")
	if _, err := (&ControlListener{d: d}).handleFirewallRestart(nil); err == nil {
		t.Fatal("a restart must not disable the running firewall")
	}
	if !d.AutomationStatus().FirewallConfigDiffers {
		t.Fatal("a restart refused the edit but the next daemon start still disables the firewall")
	}
}

package daemon

import (
	"bytes"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// restoreFirewallConfig puts back the engine configuration that a rejected
// change replaced. The change stays in the config file, so the next daemon
// start applies it unless the operator edits the file first.
func (d *Daemon) restoreFirewallConfig(cfg *firewall.FirewallConfig) {
	d.forgetSMTPNoticeUnlessApplied(cfg)
	if d.fwEngine != nil {
		d.setFirewallConfigLocked(cfg)
	}
	d.noteRejectedFirewallConfig(cfg)
}

func (d *Daemon) noteRejectedFirewallConfig(running *firewall.FirewallConfig) {
	d.fwRestored.Store(running)
	if d.firewallConfigDiffers() {
		csmlog.Warn("firewall change rejected, but the settings on disk may apply at the next daemon start")
	}
}

// After a rejection, compare against the latest running settings so a later
// successful apply clears the warning. An unreadable file cannot prove a match.
func (d *Daemon) firewallConfigDiffers() bool {
	running := d.fwRestored.Load()
	if running == nil {
		return false
	}
	if d.fwEngine != nil {
		running = d.fwEngine.Config()
	}
	saved := d.savedFirewallYAML()
	raw, err := yaml.Marshal(running)
	return err != nil || saved == nil || !bytes.Equal(raw, saved)
}

// savedFirewallYAML renders the firewall settings on disk, or nil when they
// cannot be loaded. The files are parsed again only after they change: the
// loader logs every drop-in override, and status is polled.
func (d *Daemon) savedFirewallYAML() []byte {
	cfg := d.currentCfg()
	d.fwSavedMu.Lock()
	defer d.fwSavedMu.Unlock()
	key, load, err := config.SavedConfig(cfg.ConfigFile, cfg.ConfigDir)
	if err != nil {
		return nil
	}
	if key != d.fwSavedKey {
		d.fwSavedKey, d.fwSavedYAML = key, nil
		if disk, err := load(); err == nil {
			// A marshal failure leaves nil, which counts as different.
			d.fwSavedYAML, _ = yaml.Marshal(gatedFirewallConfig(disk, d.challengeGatePort))
		}
	}
	return d.fwSavedYAML
}

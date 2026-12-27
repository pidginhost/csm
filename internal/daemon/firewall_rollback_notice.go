package daemon

import (
	"bytes"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/integrity"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// restoreFirewallConfig puts back the engine configuration that a rejected
// change replaced. The change stays in the config file, so the next daemon
// start applies it unless the operator edits the file first.
func (d *Daemon) restoreFirewallConfig(cfg *firewall.FirewallConfig) {
	if d.fwEngine == nil {
		return
	}
	d.setFirewallConfigLocked(cfg)
	d.fwRestored.Store(true)
	if d.firewallConfigDiffers() {
		csmlog.Warn("firewall change rolled back, but the config file still holds it and the next daemon start applies it")
	}
}

// firewallConfigDiffers reports, once a change was rolled back, whether the
// next daemon start would apply other firewall settings than the running
// ones. A file that cannot be loaded is not proven to match.
func (d *Daemon) firewallConfigDiffers() bool {
	engine := d.fwEngine
	if engine == nil || !d.fwRestored.Load() {
		return false
	}
	saved := d.savedFirewallYAML()
	running, err := yaml.Marshal(engine.Config())
	return err != nil || saved == nil || !bytes.Equal(running, saved)
}

// savedFirewallYAML renders the firewall settings on disk, or nil when they
// cannot be loaded. The files are parsed again only after they change: the
// loader logs every drop-in override, and status is polled.
func (d *Daemon) savedFirewallYAML() []byte {
	cfg := d.currentCfg()
	main, mainErr := integrity.HashConfigStable(cfg.ConfigFile)
	confd, confdErr := integrity.HashConfDir(cfg.ConfigDir, nil)
	if mainErr != nil || confdErr != nil {
		return nil
	}
	d.fwSavedMu.Lock()
	defer d.fwSavedMu.Unlock()
	if key := main + " " + confd; key != d.fwSavedKey {
		d.fwSavedKey, d.fwSavedYAML = key, nil
		if disk, err := config.LoadWithDir(cfg.ConfigFile, cfg.ConfigDir); err == nil {
			// A marshal failure leaves nil, which counts as different.
			d.fwSavedYAML, _ = yaml.Marshal(config.EffectiveFirewallConfig(disk))
		}
	}
	return d.fwSavedYAML
}

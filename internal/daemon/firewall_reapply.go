package daemon

import (
	"fmt"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// gatedFirewallConfig is the effective firewall configuration, with the
// challenge port opened only when the installed gate narrows that port. Any
// account can bind the port while CSM does not hold it.
func gatedFirewallConfig(cfg *config.Config, gatePort int) *firewall.FirewallConfig {
	if cfg.Challenge.ListenPort != gatePort {
		ungated := *cfg
		ungated.Challenge.PortGate.Enabled = false
		cfg = &ungated
	}
	return config.EffectiveFirewallConfig(cfg)
}

// loadEffectiveFirewallFromDisk reads csm.yaml (and conf.d) again and returns
// the firewall block the daemon would build rules from at its next start.
// A SIGHUP reload deliberately leaves restart-required blocks such as
// firewall untouched in the live config, so the re-apply commands, whose
// whole purpose is to apply an edited firewall block under a deadman,
// must read the file rather than the live snapshot.
func loadEffectiveFirewallFromDisk(configFile, confDir string, gatePort int) (*firewall.FirewallConfig, error) {
	if configFile == "" {
		return nil, fmt.Errorf("config file path unknown")
	}
	cfg, err := config.LoadWithDir(configFile, confDir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", configFile, err)
	}
	for _, res := range config.Validate(cfg) {
		if res.Level == "error" && len(res.Field) >= 8 && res.Field[:8] == "firewall" {
			return nil, fmt.Errorf("%s: %s", res.Field, res.Message)
		}
	}
	effective := gatedFirewallConfig(cfg, gatePort)
	if effective == nil || !effective.Enabled {
		return nil, fmt.Errorf("firewall is disabled in %s; re-apply would drop the ruleset", configFile)
	}
	return effective, nil
}

// refreshFirewallFromDisk installs the on-disk firewall block into the
// running engine and returns the configuration it replaced, so a rollback
// can put it back. The previous configuration is returned even when the
// engine holds none (nil) so callers can always restore.
func (d *Daemon) refreshFirewallFromDisk() (previous *firewall.FirewallConfig, err error) {
	if d.fwEngine == nil {
		return nil, fmt.Errorf("firewall engine not running")
	}
	cfg := d.currentCfg()
	effective, err := loadEffectiveFirewallFromDisk(cfg.ConfigFile, cfg.ConfigDir, d.challengeGatePort)
	if err != nil {
		d.noteRejectedFirewallConfig(d.fwEngine.Config())
		return nil, err
	}
	d.reportSMTPBlock(effective)
	previous = d.fwEngine.Config()
	d.setFirewallConfigLocked(effective)
	return previous, nil
}

// setFirewallConfigLocked replaces the engine configuration and has the
// resolver follow its hostnames. The resolver reads them once the caller
// releases firewallDeadmanMu, so it sees what the change ended with.
func (d *Daemon) setFirewallConfigLocked(cfg *firewall.FirewallConfig) {
	d.fwEngine.SetConfig(cfg)
	if d.dynDNS != nil {
		d.dynDNS.Wake()
	}
}

// SIGHUP shares the restart command's window lock. In particular it cannot
// reinstall the candidate between restoring the dump and its configuration.
func (d *Daemon) reloadFirewall() error {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	confirmFile, _, _ := firewallRollbackFiles(d.currentCfg().StatePath)
	if err := rejectPendingFirewallConfirmation(confirmFile); err != nil {
		return err
	}
	return settleFirewallApply(applyFirewallEngine(d))
}

// Background applies have no control reply to carry the warning. A retry
// or rollback here would replace a ruleset that is already live.
func settleFirewallApply(err error) error {
	var pending firewall.PendingAudit
	failure := pending.Settle(err)
	if pending {
		csmlog.Warn("firewall ruleset " + blockop.AuditPendingWarning)
	}
	return failure
}

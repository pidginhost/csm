//go:build linux

package daemon

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// The empty label makes the lookup of this host fail without asking DNS.
const unresolvableHost = "home..example"

// Taking a hostname out of the configuration ends its access with the
// firewall restart that applies it. A rollback brings the saved allow back
// with the hostname, and the next edit can still end it.
func TestDynDNSResolverFollowsFirewallReapply(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	d.cfg.Firewall.DynDNSHosts = []string{unresolvableHost}
	const home = "192.0.2.20"
	allowed := func() bool {
		st, err := firewall.LoadState(d.cfg.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(st.Allowed, func(e firewall.AllowedEntry) bool { return e.IP == home })
	}
	wantRemoved := func(when string) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); allowed(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the allow of the removed hostname stays", when)
			}
		}
	}
	writeTestFile(t, state, `{"allowed":[{"ip":"`+home+`","reason":"dyndns: `+unresolvableHost+`","source":"`+firewall.SourceDynDNS+`"}]}`)
	start()

	d.cfg.ConfigFile = filepath.Join(t.TempDir(), "csm.yaml")
	writeTestFile(t, d.cfg.ConfigFile, "firewall:\n  enabled: true\n")
	confirmFile, rollbackFile, legacyRollbackFile := firewallRollbackFiles(d.cfg.StatePath)
	if err := applyFirewallDeadmanPrepared(confirmFile, rollbackFile, legacyRollbackFile, time.Hour,
		d.refreshFirewallFromDisk, d.setFirewallConfigLocked, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	wantRemoved("apply-confirmed")

	marker := mustRead(t, confirmFile)
	firewallDeadmanMu.Lock()
	err := restoreFirewallRollback(confirmFile, rollbackFile, marker)
	firewallDeadmanMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		firewallDeadmanMu.Lock()
		taken := !d.dynDNSRestored
		firewallDeadmanMu.Unlock()
		if taken {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no cycle took up the restored allows")
		}
	}
	if !allowed() {
		t.Fatal("the rollback did not bring the saved allow back")
	}

	firewallDeadmanMu.Lock()
	_, err = d.refreshFirewallFromDisk()
	firewallDeadmanMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	wantRemoved("restart after a rollback")
}

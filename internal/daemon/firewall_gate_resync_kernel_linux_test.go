//go:build linux && nftkernel

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/nftables"

	"github.com/pidginhost/csm/internal/firewall"
)

// The re-read startup installs reaches the engine it started: with the gate
// gone from the kernel the batch proof stops demanding it.
func TestKernelStartupGateResyncReachesTheStartedEngine(t *testing.T) {
	isolatedNetns(t)
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	d.cfg.Firewall.BlockForwarded = true
	d.startFirewallUsing(firewallStartupOps{
		newEngine: firewall.NewEngine,
		apply:     (*firewall.Engine).Apply,
		unproven:  func([]string) ([]string, error) { return nil, nil },
		settled:   func([]string) ([]string, error) { return nil, nil },
	})
	if d.fwEngine == nil {
		t.Fatal("the firewall did not start")
	}
	if err := d.fwEngine.ProbeBlockState(); err != nil {
		t.Fatalf("probe with the gate built = %v", err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
	// preblock jumps to blockgate, so it goes first.
	for _, name := range []string{"preblock", "blockgate"} {
		conn.DelChain(&nftables.Chain{Name: name, Table: table})
		if err = conn.Flush(); err != nil {
			t.Fatalf("deleting %s: %v", name, err)
		}
	}
	if err = d.fwEngine.ProbeBlockState(); !errors.Is(err, firewall.ErrBlockRules) {
		t.Fatalf("probe with the gate removed behind the engine = %v, want ErrBlockRules", err)
	}
	firewallDeadmanMu.Lock()
	resync := firewallRollbackMonitor
	firewallDeadmanMu.Unlock()
	if resync == nil {
		t.Fatal("startup left no gate re-read for a rollback")
	}
	if err, _ = resync.RestoreRuleset("", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = d.fwEngine.ProbeBlockState(); err != nil {
		t.Fatalf("probe after the re-read = %v; want the gate no longer required", err)
	}
}

// Exercise the CLI snapshot and the real nft text round trip. A table edit
// present in the dump must still differ from the engine's installation proof.
func TestKernelConfirmationWindowRestoresIntegrityBaseline(t *testing.T) {
	for _, edited := range []bool{false, true} {
		t.Run(map[bool]string{true: "outside edit", false: "clean"}[edited], func(t *testing.T) {
			isolatedNetns(t)
			path := os.Getenv("PATH")
			unproven := false
			d, _, _ := gatedFirewall(t, &unproven)
			t.Setenv("PATH", path)
			d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: (*firewall.Engine).Apply})
			if d.fwEngine == nil {
				t.Fatal("engine did not start")
			}
			before, err := d.fwEngine.RulesetSnapshot()
			if err != nil || before.Applied == "" || before.Applied != before.Current {
				t.Fatalf("missing initial proof: %v", err)
			}
			if edited {
				conn, connErr := nftables.New()
				if connErr != nil {
					t.Fatal(connErr)
				}
				conn.AddChain(&nftables.Chain{Name: "extra", Table: &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}})
				if err = conn.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			dumped, err := d.fwEngine.RulesetSnapshot()
			if err != nil || dumped.Applied != before.Applied || (dumped.Current != before.Applied) != edited {
				t.Fatalf("unexpected table before the window: err=%v outside edit=%v", err, edited)
			}
			d.cfg.ConfigFile = filepath.Join(t.TempDir(), "csm.yaml")
			writeTestFile(t, d.cfg.ConfigFile, "firewall:\n  enabled: true\n  tcp_in: [8443]\n")
			c := &ControlListener{d: d}
			if _, err = c.handleFirewallApplyConfirmed(nil); err != nil {
				t.Fatal(err)
			}
			if candidate := d.fwEngine.AppliedRuleset(); candidate == "" || candidate == before.Applied {
				t.Fatal("candidate did not install a different baseline")
			}
			confirm, rollback, _ := firewallRollbackFiles(d.cfg.StatePath)
			marker := mustRead(t, confirm)
			firewallDeadmanMu.Lock()
			err = restoreFirewallRollback(confirm, rollback, marker)
			firewallDeadmanMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			after, err := d.fwEngine.RulesetSnapshot()
			if err != nil || after.Applied != before.Applied || after.Current != dumped.Current {
				t.Fatalf("restore err=%v saved baseline retained=%v dump restored=%v outside edit=%v", err, after.Applied == before.Applied, after.Current == dumped.Current, edited)
			}
		})
	}
}

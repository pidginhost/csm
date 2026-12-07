//go:build linux && nftkernel

package daemon

import (
	"errors"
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
	resync := firewallGateResync
	firewallDeadmanMu.Unlock()
	if resync == nil {
		t.Fatal("startup left no gate re-read for a rollback")
	}
	resync()
	if err = d.fwEngine.ProbeBlockState(); err != nil {
		t.Fatalf("probe after the re-read = %v; want the gate no longer required", err)
	}
}

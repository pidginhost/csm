//go:build linux && nftkernel

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

func TestKernelDurableSubnetTakeover(t *testing.T) {
	db, e, _ := durableKernelEngine(t)
	const cidr = "198.51.100.0/24"
	if err := e.BlockSubnetWithFindingID(cidr, "automatic", time.Hour, "finding-range"); err != nil {
		t.Fatal(err)
	}
	rows := e.BlockedSubnets()
	if len(rows) != 1 || !rows[0].Automatic {
		t.Fatalf("initial rows = %+v", rows)
	}
	req := firewall.ActionRequest{ID: "operator-range", Target: cidr, Reason: "operator", Source: firewall.SourceCLI}
	if err := e.BlockSubnetRequest(req, nil); err != nil {
		t.Fatal(err)
	}
	state, rev, err := db.ReadFirewallState()
	if err != nil || len(state.BlockedNet) != 1 || state.BlockedNet[0].ConfirmedAutomatic() || state.BlockedNet[0].Source != req.Source || !state.BlockedNet[0].ExpiresAt.IsZero() {
		t.Fatalf("committed rows = %+v, %v, want one permanent operator block", state.BlockedNet, err)
	}
	if err := e.UnblockSubnetIfUnchanged(rows[0]); !errors.Is(err, firewall.ErrBlockChanged) {
		t.Fatalf("stale automatic removal = %v", err)
	}
	if err := e.BlockSubnetRequest(req, nil); err != nil {
		t.Fatal(err)
	}
	if _, got, err := db.ReadFirewallState(); err != nil || got != rev {
		t.Fatalf("replayed revision = %d, %v, want %d", got, err, rev)
	}
}

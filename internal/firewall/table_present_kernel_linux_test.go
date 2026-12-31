//go:build linux && nftkernel

package firewall

import (
	"os/exec"
	"testing"
)

// The command csm prints must clear what csm reports.
func TestKernelTablePresentUntilRemoved(t *testing.T) {
	isolatedFirewallNamespace(t)
	present := func(want bool) {
		t.Helper()
		if got, err := TablePresent(); err != nil || got != want {
			t.Fatalf("TablePresent = %t, %v; want %t", got, err, want)
		}
	}
	present(false)
	e, err := newFileStoreEngine(DefaultConfig(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	present(true)
	if out, err := exec.Command("nft", "delete", "table", "inet", "csm").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	present(false)
}

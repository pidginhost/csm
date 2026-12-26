//go:build linux

package firewall

import (
	"syscall"
	"testing"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// Cloudflare edges must keep their web access through every table rebuild:
// the ranges travel in the transaction that replaces the table.
func TestApplyKeepsCloudflareRanges(t *testing.T) {
	conn, captured := nftConnCapturingRules(t)
	e := &Engine{
		conn: conn, statePath: t.TempDir(),
		cfg:         &FirewallConfig{Enabled: true, TCPIn: []int{80}},
		listTables:  func() ([]*nftables.Table, error) { return nil, nil },
		readRuleset: func() (string, error) { return "", nil },
	}
	apply := func(want int) {
		t.Helper()
		*captured = nil
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		for _, set := range []string{"cf_whitelist", "cf_whitelist6"} {
			if got := setMessages(*captured, unix.NFT_MSG_NEWSETELEM, set); got != want {
				t.Fatalf("Apply filled %s %d times, want %d", set, got, want)
			}
		}
	}

	apply(0)
	if err := e.UpdateCloudflareSet([]string{"192.0.2.0/24"}, []string{"2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	apply(1)
	apply(1)
}

// A refresh the kernel refused leaves the old ranges live, so those are the
// ones the next rebuild restores.
func TestRefusedCloudflareUpdateKeepsPreviousRanges(t *testing.T) {
	table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
	e := &Engine{
		conn: nftConnReturningErr(t, syscall.EPERM), cfg: &FirewallConfig{}, statePath: t.TempDir(),
		setCFWhitelist:  &nftables.Set{Table: table, Name: "cf_whitelist", KeyType: nftables.TypeIPAddr, Interval: true},
		setCFWhitelist6: &nftables.Set{Table: table, Name: "cf_whitelist6", KeyType: nftables.TypeIP6Addr, Interval: true},
	}
	e.SetCloudflareRanges([]string{"192.0.2.0/24"}, nil)
	if err := e.UpdateCloudflareSet([]string{"198.51.100.0/24"}, nil); err == nil {
		t.Fatal("refused update reported success")
	}
	if len(e.cloudflare4) != 1 || e.cloudflare4[0] != "192.0.2.0/24" {
		t.Fatalf("ranges for the next rebuild = %v, want the previous ones", e.cloudflare4)
	}
}

package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

type removedAllows chan string

func (removedAllows) AllowIP(_, _, _ string) error               { return nil }
func (r removedAllows) RemoveAllowIPBySource(ip, _ string) error { r <- ip; return nil }
func (removedAllows) UpdateInfraResolved(string, []string)       {}
func (removedAllows) DropInfraResolved(string)                   {}

// Taking the last hostname out of the config must still end its access.
func TestDynDNSResolverRemovesSavedAllowsWithoutHosts(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	removed := make(removedAllows, 1)
	cfg := &firewall.FirewallConfig{}

	office := firewall.AllowedEntry{IP: "192.0.2.1", Reason: "office", Source: firewall.SourceCLI}
	if d.newDynDNSResolver(cfg, removed, []firewall.AllowedEntry{office}) != nil {
		t.Fatal("resolver started with no hostname and nothing to remove")
	}

	home := firewall.AllowedEntry{IP: "192.0.2.2", Reason: "dyndns: home.example", Source: firewall.SourceDynDNS}
	resolver := d.newDynDNSResolver(cfg, removed, []firewall.AllowedEntry{office, home})
	if resolver == nil {
		t.Fatal("no resolver for the saved DynDNS allow")
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); resolver.Run(stop) }()
	defer func() { close(stop); <-done }()
	select {
	case ip := <-removed:
		if ip != home.IP {
			t.Fatalf("removed %s, want %s", ip, home.IP)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the saved DynDNS allow was not removed")
	}
}

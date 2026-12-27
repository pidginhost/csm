package config

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

// tcp6_in replaces tcp_in for IPv6, so the challenge port must reach it too.
func TestEffectiveFirewallOpensChallengePortForIPv6Override(t *testing.T) {
	cfg := &Config{Firewall: &firewall.FirewallConfig{Enabled: true, IPv6: true, TCPIn: []int{80, 443}, TCP6In: []int{80, 443}}}
	cfg.Challenge.Enabled = true
	cfg.Challenge.PortGate.Enabled = true
	cfg.Challenge.ListenAddr = "::"
	cfg.Challenge.ListenPort = 8439
	got := EffectiveFirewallConfig(cfg)
	if !slices.Contains(got.TCPIn, 8439) {
		t.Fatalf("tcp_in = %v", got.TCPIn)
	}
	if !slices.Contains(got.TCP6In, 8439) {
		t.Fatalf("tcp6_in = %v, want the challenge port: IPv6 visitors are dropped", got.TCP6In)
	}
	if len(cfg.Firewall.TCP6In) != 2 {
		t.Fatalf("loaded tcp6_in changed to %v", cfg.Firewall.TCP6In)
	}
	cfg.Firewall.TCP6In = nil
	if got := EffectiveFirewallConfig(cfg); len(got.TCP6In) != 0 {
		t.Fatalf("empty tcp6_in = %v, must keep inheriting tcp_in", got.TCP6In)
	}
}

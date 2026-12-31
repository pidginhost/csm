//go:build linux

package daemon

import (
	"errors"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

type stubPortGate struct{ closed bool }

func (g *stubPortGate) Allow(string, time.Duration) error { return nil }
func (g *stubPortGate) Revoke(string) error               { return nil }
func (g *stubPortGate) Close() error                      { g.closed = true; return nil }

func stubChallengeGate(t *testing.T, gate challenge.PortGate, err error) {
	t.Helper()
	old := newChallengePortGate
	newChallengePortGate = func(challenge.PortGateConfig) (challenge.PortGate, error) { return gate, err }
	t.Cleanup(func() { newChallengePortGate = old })
}

func gatedChallengeConfig(t *testing.T, port int) *config.Config {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{
		Enabled: true, TCPIn: []int{80}, TCP6In: []int{80}, RestrictedTCP: []int{port},
	}}
	cfg.Challenge.Enabled = true
	cfg.Challenge.PortGate.Enabled = true
	cfg.Challenge.ListenAddr = "0.0.0.0"
	cfg.Challenge.ListenPort = port
	return cfg
}

func wantChallengePort(t *testing.T, fw *firewall.FirewallConfig, port int, open bool) {
	t.Helper()
	if fw == nil {
		t.Fatal("no firewall configuration was built")
	}
	if slices.Contains(fw.TCPIn, port) != open || slices.Contains(fw.TCP6In, port) != open || slices.Contains(fw.RestrictedTCP, port) == open {
		t.Errorf("tcp_in %v, tcp6_in %v, restricted_tcp %v: want port %d open=%v", fw.TCPIn, fw.TCP6In, fw.RestrictedTCP, port, open)
	}
}

// Any account can bind the unprivileged challenge port while CSM does not hold
// it, so the first ruleset opens it only once the gate narrows it.
func TestFirewallStartupOpensChallengePortOnlyBehindItsGate(t *testing.T) {
	for name, tc := range map[string]struct {
		gate challenge.PortGate
		err  error
		open bool
	}{
		"gate installed": {gate: &stubPortGate{}, open: true},
		"gate failed":    {err: errors.New("fixture netlink failure")},
	} {
		t.Run(name, func(t *testing.T) {
			stubChallengeGate(t, tc.gate, tc.err)
			d := New(gatedChallengeConfig(t, 8439), nil, nil, "")
			t.Cleanup(d.fwJournal.close)
			var built *firewall.FirewallConfig
			d.startFirewallUsing(firewallStartupOps{newEngine: func(fw *firewall.FirewallConfig, _ string, _ firewall.StateStore) (*firewall.Engine, error) {
				built = fw
				if (d.challengeGate != nil) != tc.open {
					t.Errorf("gate present = %v when the ruleset is built, want %v", d.challengeGate != nil, tc.open)
				}
				return nil, errors.New("fixture stops here")
			}})
			wantChallengePort(t, built, 8439, tc.open)
		})
	}
}

// A firewall restart reads the challenge settings from disk, but the gate is
// installed only at daemon start and covers only the port it was given.
func TestFirewallRestartOpensOnlyTheGatedChallengePort(t *testing.T) {
	for name, tc := range map[string]struct {
		gated int
		open  bool
	}{"same port": {8439, true}, "port edited": {8440, false}, "no gate": {0, false}} {
		t.Run(name, func(t *testing.T) {
			stubChallengeGate(t, &stubPortGate{}, nil)
			d := New(gatedChallengeConfig(t, tc.gated), nil, nil, "")
			t.Cleanup(d.fwJournal.close)
			d.cfg.Challenge.PortGate.Enabled = tc.gated != 0
			d.startFirewallUsing(firewallStartupOps{newEngine: func(*firewall.FirewallConfig, string, firewall.StateStore) (*firewall.Engine, error) {
				return nil, errors.New("fixture stops here")
			}})
			d.fwEngine = &firewall.Engine{}
			d.cfg.ConfigFile = filepath.Join(t.TempDir(), "csm.yaml")
			writeTestFile(t, d.cfg.ConfigFile, "firewall:\n  enabled: true\n  tcp_in: [80]\n  tcp6_in: [80]\n  restricted_tcp: [8439]\n"+
				"challenge:\n  enabled: true\n  listen_addr: 0.0.0.0\n  listen_port: 8439\n  port_gate:\n    enabled: true\n")
			if _, err := d.refreshFirewallFromDisk(); err != nil {
				t.Fatal(err)
			}
			wantChallengePort(t, d.fwEngine.Config(), 8439, tc.open)
		})
	}
}

// Whoever took the port first keeps CSM from listening. The firewall has
// opened the port by then, so the gate must stay in front of that program.
func TestChallengePortStaysGatedWhenAnotherProgramHoldsIt(t *testing.T) {
	holder, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	gate := &stubPortGate{}
	stubChallengeGate(t, gate, nil)
	d := New(gatedChallengeConfig(t, holder.Addr().(*net.TCPAddr).Port), nil, nil, "")
	d.fwEngine = &firewall.Engine{}
	d.startChallengeServer()
	if d.challengeServer != nil || d.ipList != nil {
		t.Fatal("challenge server started on a port another program holds")
	}
	if gate.closed || d.challengeGate == nil {
		t.Error("the gate was removed while the firewall accepts the port")
	}
}

// Stopping the daemon does not remove its main firewall rules. A new
// holder of the port must still be behind the gate.
func TestChallengeGateSurvivesDaemonStop(t *testing.T) {
	gate := &stubPortGate{}
	stubChallengeGate(t, gate, nil)
	d := New(gatedChallengeConfig(t, 8439), nil, nil, "")
	if err := d.attachChallengePortGate(); err != nil {
		t.Fatal(err)
	}
	d.stopChallengeServer()
	if gate.closed || d.challengeGate != gate {
		t.Fatal("shutdown removed the gate while the port was still accepted")
	}
}

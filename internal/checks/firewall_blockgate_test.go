package checks

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
)

// gateListing prints the base table plus the requested gate chains. A
// surviving preblock still names blockgate in its jump, so the check must
// match the chain header, not the bare name.
func gateListing(preblock, blockgate bool) string {
	var b strings.Builder
	b.WriteString("table inet csm {\n\tset blocked_ips { type ipv4_addr; }\n\tset allowed_ips { type ipv4_addr; }\n\tset infra_ips { type ipv4_addr; }\n")
	if preblock {
		b.WriteString("\tchain preblock {\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\tip saddr @blocked_ips jump blockgate\n\t}\n")
	}
	if blockgate {
		b.WriteString("\tchain blockgate {\n\t\tip saddr @infra_ips accept\n\t\tdrop\n\t}\n")
	}
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n}\n")
	return b.String()
}

func TestFirewallCheckRequiresBlockGate(t *testing.T) {
	previous := getIPBlocker()
	t.Cleanup(func() { SetIPBlocker(previous) })
	both := []string{"Firewall missing expected component: chain preblock", "Firewall missing expected component: chain blockgate"}
	for _, tc := range []struct {
		name              string
		key               bool
		snapshot          bool // false: no engine, the check lists the live table itself
		applied           bool
		livePre, liveGate bool
		want              []string
	}{
		{"on, intact", true, true, true, true, true, nil},
		{"on, blockgate removed", true, true, true, true, false, []string{"Firewall missing expected component: chain blockgate"}},
		{"on, both removed", true, true, true, false, false, both},
		{"off, never built", false, true, false, false, false, nil},
		{"off, applied snapshot wins", false, true, true, false, false, both},
		{"on, applied snapshot wins", true, true, false, false, false, nil},
		{"on, no snapshot", true, false, false, false, false, both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := state.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			live := gateListing(tc.livePre, tc.liveGate)
			if tc.snapshot {
				SetIPBlocker(&monitoredFirewall{current: live, applied: gateListing(tc.applied, tc.applied), blockGateRequired: tc.applied})
			} else {
				SetIPBlocker(nil)
				withMockCmd(t, &mockCmd{runAllowNonZero: func(string, ...string) ([]byte, error) { return []byte(live), nil }})
			}
			cfg := &config.Config{}
			cfg.Firewall = &firewall.FirewallConfig{Enabled: true, IPv6: true, BlockForwarded: tc.key}
			var got []string
			for _, f := range CheckFirewall(context.Background(), cfg, st) {
				if f.Check != "firewall" || !strings.HasPrefix(f.Message, "Firewall missing expected component:") {
					continue
				}
				if f.Severity != alert.High {
					t.Errorf("%q severity = %v, want High", f.Message, f.Severity)
				}
				got = append(got, f.Message)
			}
			slices.Sort(got)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("missing-component findings = %v, want %v", got, want)
			}
		})
	}
}

func TestFirewallCheckMatchesGateDeclarations(t *testing.T) {
	previous := getIPBlocker()
	t.Cleanup(func() { SetIPBlocker(previous) })
	SetIPBlocker(nil)
	live := strings.NewReplacer("chain preblock {", "chain preblock_old {", "chain blockgate {", "chain blockgate_old {").Replace(gateListing(true, true))
	live = strings.Replace(live, "policy accept;", "policy accept;\n\t\tcomment \"chain preblock { and chain blockgate {\"", 1)
	withMockCmd(t, &mockCmd{runAllowNonZero: func(string, ...string) ([]byte, error) { return []byte(live), nil }})
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	got := firewallCheckMessages(t, st, &firewall.FirewallConfig{Enabled: true, IPv6: true, BlockForwarded: true})
	for _, chain := range []string{"preblock", "blockgate"} {
		if !slices.Contains(got, "Firewall missing expected component: chain "+chain) {
			t.Errorf("missing chain %s went unreported: %v", chain, got)
		}
	}
}

package daemon

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
)

type cliFirewall struct {
	err        error
	cloudflare bool
	subnet     string
	calls      []string
}

func (f *cliFirewall) BlockIPForce(ip, reason, source string, timeout time.Duration) error {
	f.calls = append(f.calls, "block "+ip+" "+timeout.String()+" "+source+" "+reason)
	return f.err
}

func (f *cliFirewall) BlockIP(ip, _ string, _ time.Duration) error {
	f.calls = append(f.calls, "automatic block "+ip)
	return nil
}

func (f *cliFirewall) UnblockIP(ip string) error {
	f.calls = append(f.calls, "unblock "+ip)
	return f.err
}

func (f *cliFirewall) CloudflareCovers(string) bool { return f.cloudflare }

func (f *cliFirewall) BlockedSubnetCovering(string) (string, bool) { return f.subnet, f.subnet != "" }

// The text and errors `csm firewall deny`, `tempban` and `remove` print are
// read by operators and scripts: they stay as they are.
func TestFirewallOperatorRepliesStayTheSame(t *testing.T) {
	block := (*ControlListener).handleFirewallBlock
	tempban := (*ControlListener).handleFirewallTempBan
	unblock := (*ControlListener).handleFirewallUnblock
	down := errors.New("engine down")
	for name, tc := range map[string]struct {
		handler func(*ControlListener, json.RawMessage) (any, error)
		args    control.FirewallIPArgs
		fw      *cliFirewall
		reply   string
		err     string
		call    string
	}{
		"block": {block, control.FirewallIPArgs{IP: "192.0.2.10", Reason: "bad actor"}, &cliFirewall{},
			"Blocked 192.0.2.10 - bad actor", "", "block 192.0.2.10 0s cli bad actor"},
		"block default reason": {block, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{},
			"Blocked 192.0.2.10 - Blocked via CLI", "", "block 192.0.2.10 0s cli Blocked via CLI"},
		"block private": {block, control.FirewallIPArgs{IP: "10.1.2.3"}, &cliFirewall{},
			"Blocked 10.1.2.3 - Blocked via CLI", "", "block 10.1.2.3 0s cli Blocked via CLI"},
		"block behind cloudflare": {block, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{cloudflare: true},
			"Blocked 192.0.2.10 - Blocked via CLI (warning: " + firewall.CloudflareCoverageWarning + ")", "", "block 192.0.2.10 0s cli Blocked via CLI"},
		"block fails": {block, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{err: down},
			"", "block 192.0.2.10: engine down", "block 192.0.2.10 0s cli Blocked via CLI"},
		"block invalid": {block, control.FirewallIPArgs{IP: "nope"}, &cliFirewall{}, "", `invalid ip: "nope"`, ""},
		"block off":     {block, control.FirewallIPArgs{IP: "192.0.2.10"}, nil, "", "firewall disabled in csm.yaml", ""},
		"tempban": {tempban, control.FirewallIPArgs{IP: "192.0.2.10", Timeout: "2h"}, &cliFirewall{},
			"Temp-banned 192.0.2.10 for 2h0m0s - Temp-banned via CLI", "", "block 192.0.2.10 2h0m0s cli Temp-banned via CLI"},
		"tempban behind cloudflare": {tempban, control.FirewallIPArgs{IP: "192.0.2.10", Timeout: "2h", Reason: "r"}, &cliFirewall{cloudflare: true},
			"Temp-banned 192.0.2.10 for 2h0m0s - r (warning: " + firewall.CloudflareCoverageWarning + ")", "", "block 192.0.2.10 2h0m0s cli r"},
		"tempban fails": {tempban, control.FirewallIPArgs{IP: "192.0.2.10", Timeout: "2h"}, &cliFirewall{err: down},
			"", "tempban 192.0.2.10: engine down", "block 192.0.2.10 2h0m0s cli Temp-banned via CLI"},
		"tempban invalid": {tempban, control.FirewallIPArgs{IP: "nope", Timeout: "2h"}, &cliFirewall{}, "", `invalid ip: "nope"`, ""},
		"tempban off":     {tempban, control.FirewallIPArgs{IP: "192.0.2.10", Timeout: "2h"}, nil, "", "firewall disabled in csm.yaml", ""},
		"unblock":         {unblock, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{}, "Unblocked 192.0.2.10", "", "unblock 192.0.2.10"},
		"unblock in subnet": {unblock, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{subnet: "192.0.2.0/24"},
			"Unblocked 192.0.2.10 (still dropped by blocked subnet 192.0.2.0/24; unblock that subnet to restore access)", "", "unblock 192.0.2.10"},
		"unblock fails": {unblock, control.FirewallIPArgs{IP: "192.0.2.10"}, &cliFirewall{err: down},
			"", "unblock 192.0.2.10: engine down", "unblock 192.0.2.10"},
		"unblock invalid": {unblock, control.FirewallIPArgs{IP: "nope"}, &cliFirewall{}, "", `invalid ip: "nope"`, ""},
		"unblock off":     {unblock, control.FirewallIPArgs{IP: "192.0.2.10"}, nil, "", "firewall disabled in csm.yaml", ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := newListenerForTest(t)
			if tc.fw != nil {
				c.d.operatorFW = tc.fw
			}
			raw, err := json.Marshal(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tc.handler(c, raw)
			var reply, failure string
			if err != nil {
				failure = err.Error()
			} else {
				reply = got.(control.FirewallAckResult).Message
			}
			if reply != tc.reply || failure != tc.err {
				t.Fatalf("reply = %q, error = %q; want %q, %q", reply, failure, tc.reply, tc.err)
			}
			var call string
			if tc.fw != nil && len(tc.fw.calls) > 0 {
				call = tc.fw.calls[0]
			}
			if call != tc.call || (tc.fw != nil && len(tc.fw.calls) > 1) {
				t.Fatalf("firewall calls = %q, want only %q", tc.fw.calls, tc.call)
			}
		})
	}
}

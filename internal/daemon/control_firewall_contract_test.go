package daemon

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/blockop/blockoptest"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestCLIOperatorBlockContract(t *testing.T) {
	blockoptest.Run(t, func(t *testing.T, fw blockop.Firewall) blockoptest.Caller {
		c := newListenerForTest(t)
		c.d.operatorFW = fw
		send := func(handler func(json.RawMessage) (any, error), args control.FirewallIPArgs) (string, error) {
			raw, err := json.Marshal(args)
			if err != nil {
				return "", err
			}
			reply, err := handler(raw)
			if err != nil {
				return "", err
			}
			return reply.(control.FirewallAckResult).Message, nil
		}
		return blockoptest.Caller{
			Source: firewall.SourceCLI,
			Block: func(ip string, ttl time.Duration) (string, error) {
				if ttl > 0 {
					return send(c.handleFirewallTempBan, control.FirewallIPArgs{IP: ip, Timeout: ttl.String()})
				}
				return send(c.handleFirewallBlock, control.FirewallIPArgs{IP: ip})
			},
			Unblock: func(ip string) (string, error) {
				return send(c.handleFirewallUnblock, control.FirewallIPArgs{IP: ip})
			},
		}
	})
}

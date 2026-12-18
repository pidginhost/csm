package daemon

import (
	"net"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// Two containers talking over their own network must not raise the
// phoning-home finding. The same process dialling anywhere else still does.
func TestEvaluateConnectionEventContainerNeighbour(t *testing.T) {
	previous := containerNetworkPeer
	t.Cleanup(func() { containerNetworkPeer = previous })
	containerNetworkPeer = func(pid uint32, dst net.IP) bool {
		return pid == 4242 && dst.Equal(net.ParseIP("172.18.0.3"))
	}

	outbound := func(pid uint32, dst string) int {
		ev := ConnectionEvent{UID: 1001, PID: pid, Family: 2, DstPort: 3306, DstIP: net.ParseIP(dst).To4(), Comm: "php"}
		n := 0
		for _, f := range evaluateConnectionEvent(&config.Config{}, platform.MTAIdents{}, ev, "alice") {
			if f.Check == "user_outbound_connection" {
				n++
			}
		}
		return n
	}
	if got := outbound(4242, "172.18.0.3"); got != 0 {
		t.Errorf("container neighbour: %d findings, want 0", got)
	}
	if got := outbound(4242, "172.18.0.4"); got != 1 {
		t.Errorf("same process, other destination: %d findings, want 1", got)
	}
	if got := outbound(7, "172.18.0.3"); got != 1 {
		t.Errorf("other process, same destination: %d findings, want 1", got)
	}
}

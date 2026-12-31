//go:build linux && nftkernel

package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// isolatedNetns moves the test's locked OS thread into a fresh network
// namespace, so Apply never touches the host's ruleset.
func isolatedNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = unix.Close(fd)
		runtime.UnlockOSThread()
		t.Fatalf("kernel firewall tests require CAP_SYS_ADMIN and CAP_NET_ADMIN: %v", err)
	}
	t.Cleanup(func() {
		err := unix.Setns(fd, unix.CLONE_NEWNET)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatalf("restore network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

// An operator's block of a range CSM already blocked automatically is the
// operator's: an unban of an address inside the range keeps it.
func TestUnbanKeepsOperatorBlockOverAutomaticRange(t *testing.T) {
	isolatedNetns(t)
	const cidr = "198.51.100.0/24"
	e, err := firewallEngine(t, &firewall.FirewallConfig{Enabled: true}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	if err = e.BlockSubnetWithFindingID(cidr, "auto-netblock", time.Hour, "finding-net"); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, "")
	s.blocker = e
	w := httptest.NewRecorder()
	s.apiFirewallDenySubnet(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"cidr":"`+cidr+`","reason":"operator deny"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("operator block = %d %s", w.Code, w.Body.String())
	}
	w = postScopedUnban(t, s, "198.51.100.7", "admin")
	var result struct {
		Removed string `json:"subnet_removed"`
		Kept    string `json:"subnet_kept"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Removed != "" || result.Kept != cidr {
		t.Fatalf("unban = %d %s; want the subnet kept", w.Code, w.Body.String())
	}
	if !e.IsSubnetBlocked(cidr) {
		t.Fatal("the unban removed the operator's subnet block")
	}
}

// firewallEngine builds an engine on a database of its own below statePath.
func firewallEngine(t *testing.T, cfg *firewall.FirewallConfig, statePath string) (*firewall.Engine, error) {
	t.Helper()
	db, _, err := store.OpenFirewall(statePath, nil)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = db.Close() })
	return firewall.NewEngine(cfg, statePath, db)
}

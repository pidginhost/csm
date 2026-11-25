package webui

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

func checkWithState(t *testing.T, state firewall.FirewallState, ip string) map[string]interface{} {
	t.Helper()
	s := newTestServerWithFirewall(t, "tok")
	fwDir := filepath.Join(s.cfg.StatePath, "firewall")
	if err := os.MkdirAll(fwDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiFirewallCheck(w, httptest.NewRequest("GET", "/?ip="+ip, nil))
	return decodeFirewallCheckBody(t, w)
}

func TestFirewallCheckTemporarySubnetIsTemporary(t *testing.T) {
	body := checkWithState(t, firewall.FirewallState{
		BlockedNet: []firewall.SubnetEntry{{CIDR: "203.0.113.0/24", Reason: "subnet abuse", ExpiresAt: time.Now().Add(24 * time.Hour)}},
	}, "203.0.113.9")
	if body["permanent"] != nil {
		t.Fatalf("temporary subnet reported as permanent: %v", body)
	}
	temp, _ := body["temporary"].(string)
	if !strings.Contains(temp, "Subnet block: 203.0.113.0/24 - subnet abuse") || !strings.Contains(temp, "expires in") {
		t.Fatalf("temporary = %q", temp)
	}
	if body["expires_at"] == nil {
		t.Fatalf("expires_at missing: %v", body)
	}
}

func TestFirewallCheckKeepsOwnBlockInsideSubnet(t *testing.T) {
	body := checkWithState(t, firewall.FirewallState{
		Blocked:    []firewall.BlockedEntry{{IP: "203.0.113.9", Reason: "own reason"}},
		BlockedNet: []firewall.SubnetEntry{{CIDR: "203.0.113.0/24", Reason: "subnet abuse"}},
	}, "203.0.113.9")
	if body["permanent"] != "own reason" {
		t.Fatalf("permanent = %v, want the address's own reason", body["permanent"])
	}
}

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
)

type cloudflareCoverageTestChecker bool

func (c cloudflareCoverageTestChecker) CloudflareCovers(string) bool { return bool(c) }

func TestCloudflareCoverageSuffix(t *testing.T) {
	want := " (warning: " + firewall.CloudflareCoverageWarning + ")"
	if got := cloudflareCoverageSuffix(cloudflareCoverageTestChecker(true), "203.0.113.9"); got != want {
		t.Fatalf("covered suffix = %q, want %q", got, want)
	}
	if got := cloudflareCoverageSuffix(cloudflareCoverageTestChecker(false), "203.0.113.9"); got != "" {
		t.Fatalf("uncovered suffix = %q, want empty", got)
	}
}

func TestHandleFirewallStatusReturnsLiveState(t *testing.T) {
	// Use the simpler in-memory harness. cfg is zero-value so
	// cfg.Firewall is nil and cfg.StatePath is "" — LoadState tolerates
	// the missing state directory and returns an empty state.
	c := newListenerForTest(t)
	raw, err := c.handleFirewallStatus(nil)
	if err != nil {
		t.Fatalf("handleFirewallStatus: %v", err)
	}
	r := raw.(control.FirewallStatusResult)
	if r.Enabled {
		t.Errorf("Enabled=true on harness daemon; expected false")
	}
}

func TestHandleFirewallGrepDoesNotMatchNonexistent(t *testing.T) {
	c := newListenerForTest(t)
	argsJSON, _ := json.Marshal(control.FirewallGrepArgs{Pattern: "nonexistent-pattern"})
	raw, err := c.handleFirewallGrep(argsJSON)
	if err != nil {
		t.Fatalf("handleFirewallGrep: %v", err)
	}
	r := raw.(control.FirewallListResult)
	for _, line := range r.Lines {
		if strings.Contains(line, "nonexistent-pattern") {
			t.Errorf("did not expect matches, got %q", line)
		}
	}
}

func TestHandleFirewallBlockRejectsInvalidIP(t *testing.T) {
	// Validation runs before the engine check, so nil fwEngine is fine.
	c := newListenerForTest(t)
	argsJSON, _ := json.Marshal(control.FirewallIPArgs{IP: "not-an-ip"})
	_, err := c.handleFirewallBlock(argsJSON)
	if err == nil || !strings.Contains(err.Error(), "invalid ip") {
		t.Errorf("want invalid-ip error, got %v", err)
	}
}

func TestHandleFirewallBlockErrorsWhenEngineNil(t *testing.T) {
	c := newListenerForTest(t) // fwEngine is nil
	argsJSON, _ := json.Marshal(control.FirewallIPArgs{IP: "1.2.3.4"})
	_, err := c.handleFirewallBlock(argsJSON)
	if err == nil || !strings.Contains(err.Error(), "firewall disabled") {
		t.Errorf("want 'firewall disabled' error, got %v", err)
	}
}

func TestHandleFirewallTempBanParsesTimeout(t *testing.T) {
	c := newListenerForTest(t)
	// Engine is nil, so we expect the "firewall disabled" error — but
	// only after the timeout string parses. An invalid duration should
	// error before we reach the engine check.
	argsJSON, _ := json.Marshal(control.FirewallIPArgs{
		IP: "1.2.3.4", Timeout: "garbage",
	})
	_, err := c.handleFirewallTempBan(argsJSON)
	if err == nil || !strings.Contains(err.Error(), "duration") {
		t.Errorf("want duration-parse error, got %v", err)
	}
}

// The engine reads a zero expiry as permanent.
func TestHandleFirewallTemporaryRefusesNonPositiveTimeout(t *testing.T) {
	c := newListenerForTest(t)
	for name, handle := range map[string]func(json.RawMessage) (any, error){
		"tempban":   c.handleFirewallTempBan,
		"tempallow": c.handleFirewallTempAllow,
	} {
		for _, timeout := range []string{"0s", "-1h"} {
			argsJSON, _ := json.Marshal(control.FirewallIPArgs{IP: "192.0.2.1", Timeout: timeout})
			if _, err := handle(argsJSON); err == nil || !strings.Contains(err.Error(), "longer than zero") {
				t.Errorf("%s %s: want a duration error, got %v", name, timeout, err)
			}
		}
	}
}

func TestHandleFirewallDenySubnetRejectsInvalidCIDR(t *testing.T) {
	c := newListenerForTest(t)
	argsJSON, _ := json.Marshal(control.FirewallSubnetArgs{CIDR: "not-a-cidr"})
	_, err := c.handleFirewallDenySubnet(argsJSON)
	if err == nil || !strings.Contains(err.Error(), "invalid cidr") {
		t.Errorf("want invalid-cidr error, got %v", err)
	}
}

func TestHandleFirewallDenyFileBatchSkipsInvalids(t *testing.T) {
	// Engine is nil so the handler errors before calling BlockIP. We're
	// checking the early arg-shape path: empty IPs should be rejected,
	// a mix of valid/invalid would be counted — but nil engine stops
	// actual work. So just validate the "no IPs" rejection here.
	c := newListenerForTest(t)
	argsJSON, _ := json.Marshal(control.FirewallFileArgs{IPs: nil})
	_, err := c.handleFirewallDenyFile(argsJSON)
	if err == nil || !strings.Contains(err.Error(), "no ips") {
		t.Errorf("want no-ips error, got %v", err)
	}
}

func TestHandleFirewallRestartErrorsWhenEngineNil(t *testing.T) {
	c := newListenerForTest(t)
	_, err := c.handleFirewallRestart(nil)
	if err == nil || !strings.Contains(err.Error(), "engine not running") {
		t.Errorf("want engine-not-running error, got %v", err)
	}
}

func TestHandleFirewallRestartRejectsPendingConfirmation(t *testing.T) {
	c := newListenerForTest(t)
	c.d.fwEngine = new(firewall.Engine)
	c.d.cfg.StatePath = t.TempDir()
	confirmFile, _, _ := firewallRollbackFiles(c.d.cfg.StatePath)
	if err := os.MkdirAll(filepath.Dir(confirmFile), 0o700); err != nil {
		t.Fatalf("mkdir rollback dir: %v", err)
	}
	if err := os.WriteFile(confirmFile, newFirewallConfirmMarker(time.Now().Add(time.Minute)), 0o600); err != nil {
		t.Fatalf("write confirm marker: %v", err)
	}

	_, err := c.handleFirewallRestart(nil)
	if err == nil || !strings.Contains(err.Error(), "confirmation already pending") {
		t.Fatalf("handleFirewallRestart error = %v, want pending-confirmation error", err)
	}
}

func TestHandleFirewallConfirmNoPending(t *testing.T) {
	c := newListenerForTest(t)
	c.d.cfg.StatePath = t.TempDir()
	raw, err := c.handleFirewallConfirm(nil)
	if err != nil {
		t.Fatalf("handleFirewallConfirm: %v", err)
	}
	r := raw.(control.FirewallAckResult)
	if !strings.Contains(r.Message, "No pending") {
		t.Errorf("expected 'No pending' message, got %q", r.Message)
	}
}

// The rules are live by the time the counts are read, so a bad state file
// must not cost the operator the answer.
func TestSavedFirewallCounts(t *testing.T) {
	dir := t.TempDir()
	const format = "%d blocked, %d allowed."
	if got := savedFirewallCounts(dir, format); got != "0 blocked, 0 allowed." {
		t.Errorf("no saved state: %q", got)
	}
	if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "firewall", "state.json")
	if err := os.WriteFile(path, []byte(`{"allowed":[{"ip":"192.0.2.1"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := savedFirewallCounts(dir, format); got != "0 blocked, 1 allowed." {
		t.Errorf("saved state: %q", got)
	}
	if err := os.WriteFile(path, []byte(`{"blocked":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := savedFirewallCounts(dir, format); !strings.HasPrefix(got, "Block and allow counts are unavailable: ") {
		t.Errorf("truncated state: %q", got)
	}
}

func TestHandleFirewallApplyConfirmedRefusesOutOfRangeMinutes(t *testing.T) {
	c := newListenerForTest(t)
	for _, minutes := range []int{-1, 61} {
		raw, _ := json.Marshal(control.FirewallApplyConfirmedArgs{Minutes: minutes})
		if _, err := c.handleFirewallApplyConfirmed(raw); err == nil || !strings.Contains(err.Error(), "1 to 60") {
			t.Errorf("%d minutes: %v", minutes, err)
		}
	}
}

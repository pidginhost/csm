//go:build !linux

package firewall

import (
	"errors"
	"testing"
	"time"
)

func TestNewEngineReturnsError(t *testing.T) {
	e, err := NewEngine(nil, "", nil)
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("NewEngine err = %v, want ErrUnsupportedPlatform", err)
	}
	if e != nil {
		t.Errorf("NewEngine engine = %v, want nil", e)
	}
}

// Every mutating stub must fail loudly. A nil-success stub lets a caller
// record a phantom block that never reached any kernel.
func TestNonLinuxStubMutatorsReturnErrUnsupportedPlatform(t *testing.T) {
	e := &Engine{}
	outcome, lengthenErr := e.LengthenBlockWithFindingID("203.0.113.5", "r", "f", time.Hour)
	if outcome != BlockOutcomeNoop {
		t.Fatalf("lengthen outcome = %v", outcome)
	}
	calls := []struct {
		name string
		err  error
	}{
		{"Apply", e.Apply()},
		{"BlockIP", e.BlockIP("203.0.113.5", "r", 0)},
		{"BlockIPForce", e.BlockIPForce("203.0.113.5", "r", "", 0)},
		{"BlockIPForcePreserveLifetime", e.BlockIPForcePreserveLifetime("203.0.113.5", "r", SourceWebUI, time.Hour)},
		{"PromoteToPermanentBlock", e.PromoteToPermanentBlock("203.0.113.5", "r")},
		{"LengthenBlockWithFindingID", lengthenErr},
		{"UnblockIP", e.UnblockIP("203.0.113.5")},
		{"UnbanIP", e.UnbanIP("203.0.113.5")},
		{"AllowIP", e.AllowIP("203.0.113.5", "r", "")},
		{"RemoveAllowIP", e.RemoveAllowIP("203.0.113.5")},
		{"RemoveAllowIPBySrc", e.RemoveAllowIPBySource("203.0.113.5", "cli")},
		{"BlockSubnet", e.BlockSubnet("203.0.113.0/24", "r", 0)},
		{"BlockSubnetRequest", e.BlockSubnetRequest(ActionRequest{Target: "203.0.113.0/24", Source: SourceCLI})},
		{"ValidateSubnetBlock", e.ValidateSubnetBlock("203.0.113.0/24")},
		{"UnblockSubnet", e.UnblockSubnet("203.0.113.0/24")},
		{"UnblockSubnetIfUnchanged", e.UnblockSubnetIfUnchanged(SubnetEntry{CIDR: "203.0.113.0/24"})},
		{"TempAllowIP", e.TempAllowIP("203.0.113.5", "r", "", 0)},
		{"AllowIPPort", e.AllowIPPort("203.0.113.5", 25, "tcp", "r", "")},
		{"RemoveAllowIPPort", e.RemoveAllowIPPort("203.0.113.5", 25, "tcp")},
		{"FlushBlocked", e.FlushBlocked()},
		{"UpdateCloudflareSet", e.UpdateCloudflareSet(nil, nil)},
		{"RefreshDOSExemptSets", e.RefreshDOSExemptSets(nil)},
	}
	for _, call := range calls {
		if !errors.Is(call.err, ErrUnsupportedPlatform) {
			t.Errorf("%s = %v, want ErrUnsupportedPlatform", call.name, call.err)
		}
	}
}

func TestNonLinuxStubBlockIPOutcomeErrors(t *testing.T) {
	e := &Engine{}
	outcome, err := e.BlockIPOutcome("203.0.113.5", "r", 0)
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("BlockIPOutcome err = %v, want ErrUnsupportedPlatform", err)
	}
	if outcome != BlockOutcomeNoop {
		t.Errorf("BlockIPOutcome outcome = %q, want noop", outcome)
	}
	outcome, err = e.BlockIPRequest(ActionRequest{Target: "203.0.113.5", Automatic: true, LoginSpray: true, TTL: time.Hour})
	if !errors.Is(err, ErrUnsupportedPlatform) || outcome != BlockOutcomeNoop {
		t.Errorf("BlockIPRequest = %q, %v, want noop and ErrUnsupportedPlatform", outcome, err)
	}
}

func TestNonLinuxStubIsBlockedLiveErrors(t *testing.T) {
	e := &Engine{}
	blocked, err := e.IsBlockedLive("203.0.113.5")
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("IsBlockedLive err = %v, want ErrUnsupportedPlatform", err)
	}
	if blocked {
		t.Error("IsBlockedLive = true on stub")
	}
}

func TestNonLinuxStubLiveBlockedSetErrors(t *testing.T) {
	e := &Engine{}
	snapshot, err := e.LiveBlockedSet()
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("LiveBlockedSet err = %v, want ErrUnsupportedPlatform", err)
	}
	if snapshot.V4 != nil || snapshot.V6 != nil || snapshot.HasV4 || snapshot.HasV6 {
		t.Errorf("LiveBlockedSet snapshot = %+v, want zero value", snapshot)
	}
}

// Read-only stubs stay inert so status paths degrade gracefully.
func TestNonLinuxStubReadsStayInert(t *testing.T) {
	if possible, err := TablesPossible(); possible || err != nil {
		t.Errorf("TablesPossible = %v, %v, want false, nil", possible, err)
	}
	e := &Engine{}
	if n := e.BlockedCount(); n != 0 {
		t.Errorf("BlockedCount = %d", n)
	}
	if counts := e.RuleCounts(); counts != (RuleCounts{}) {
		t.Errorf("RuleCounts = %+v, want zero value", counts)
	}
	if e.IsBlocked("203.0.113.5") {
		t.Error("IsBlocked should return false")
	}
	if e.IsAllowed("203.0.113.5") {
		t.Error("IsAllowed should return false")
	}
	if e.IsSubnetBlocked("203.0.113.0/24") {
		t.Error("IsSubnetBlocked should return false")
	}
	if cidr, ok := e.BlockedSubnetCovering("203.0.113.5"); cidr != "" || ok {
		t.Errorf("BlockedSubnetCovering = (%q, %t), want empty false", cidr, ok)
	}
	if n := e.CleanExpiredAllows(); n != 0 {
		t.Errorf("CleanExpiredAllows = %d", n)
	}
	if n := e.CleanExpiredSubnets(); n != 0 {
		t.Errorf("CleanExpiredSubnets = %d", n)
	}
	if subnets := e.BlockedSubnets(); subnets != nil {
		t.Errorf("BlockedSubnets = %v, want nil", subnets)
	}
	if s := e.Status(); s != nil {
		t.Errorf("Status = %v, want nil", s)
	}
	v4, v6 := e.CloudflareIPs()
	if v4 != nil || v6 != nil {
		t.Errorf("CloudflareIPs = (%v, %v)", v4, v6)
	}
	if e.CloudflareCovers("198.51.100.7") {
		t.Error("CloudflareCovers should return false")
	}
}

// An admission snapshot is unavailable, never an empty set with room.
func TestNonLinuxBlockAdmissionSnapshotIsUnavailable(t *testing.T) {
	got, err := (&Engine{}).BlockAdmissionSnapshot([]BlockMember{{Action: "act_one", IP: "203.0.113.5"}}, nil)
	if !errors.Is(err, ErrUnsupportedPlatform) || got.Answers != nil {
		t.Fatalf("snapshot = %+v, %v; want ErrUnsupportedPlatform", got, err)
	}
}

// A held check is unavailable, never an answer that every block left.
func TestNonLinuxHeldBlockActionsIsUnavailable(t *testing.T) {
	held, err := (&Engine{}).HeldBlockActions([]BlockAction{{Action: "act_one", IP: "203.0.113.5"}})
	if !errors.Is(err, ErrUnsupportedPlatform) || held != nil {
		t.Fatalf("held = %v, %v; want ErrUnsupportedPlatform", held, err)
	}
}

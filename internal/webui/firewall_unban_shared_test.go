package webui

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

func TestUnbanReportsSharedRangeOnlyAsKept(t *testing.T) {
	const cidr = "198.51.100.0/24"
	legacy := firewall.SubnetEntry{CIDR: cidr, Reason: "legacy", Automatic: true}
	admission := firewall.SubnetEntry{CIDR: cidr, Reason: "admission", ActionID: "act_range"}
	other := firewall.SubnetEntry{CIDR: "198.51.100.0/25", Reason: "other", Automatic: true}
	for _, rows := range [][]firewall.SubnetEntry{{legacy, admission}, {admission, legacy, other}} {
		s := newTestServer(t, "")
		fb := &liveSubnetBlocker{&recordingSubnetBlocker{fullBlocker: newFullBlocker()}, rows}
		fb.subnetsBlocked[cidr] = legacy.Reason
		fb.subnetsBlocked[other.CIDR] = other.Reason
		s.blocker = fb
		w := postScopedUnban(t, s, "198.51.100.7", "unban")
		var result struct {
			Removed string `json:"subnet_removed"`
			Kept    string `json:"subnet_kept"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		wantRemoved := ""
		wantRows := []firewall.SubnetEntry{legacy}
		if len(rows) == 3 {
			wantRemoved = other.CIDR
			wantRows = append(wantRows, other)
		}
		if result.Kept != cidr || result.Removed != wantRemoved || !slices.Equal(fb.asked, wantRows) {
			t.Errorf("response = %+v, removals = %+v, want kept %q and removed %q", result, fb.asked, cidr, wantRemoved)
		}
	}
}

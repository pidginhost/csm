package webui

import (
	"encoding/json"
	"slices"
	"strings"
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

// Every range that kept or released the address is named, each once and in
// row order. A range a kept row still holds is not released, even when a
// sibling row for it was removed. The singular fields name the first.
func TestUnbanNamesEveryKeptSubnet(t *testing.T) {
	const wide, half, quarter, eighth, sixteenth = "198.51.100.0/24", "198.51.100.0/25", "198.51.100.0/26", "198.51.100.0/27", "198.51.100.0/28"
	rows := []firewall.SubnetEntry{
		{CIDR: wide, Reason: "operator"},
		{CIDR: wide, Reason: "legacy", Automatic: true},
		{CIDR: half, Reason: "admission", ActionID: "act_range"},
		{CIDR: quarter, Reason: "legacy", Automatic: true},
		{CIDR: eighth, Reason: "legacy", Automatic: true},
		{CIDR: sixteenth, Reason: "operator"},
		{CIDR: wide, Reason: "operator again"},
	}
	for _, tc := range []struct {
		scope         string
		kept, removed []string
	}{
		{"unban", []string{wide, half, sixteenth}, []string{quarter, eighth}},
		{"admin", []string{wide, sixteenth}, []string{half, quarter, eighth}},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			s := newTestServer(t, "")
			fb := &liveSubnetBlocker{&recordingSubnetBlocker{fullBlocker: newFullBlocker()}, rows}
			for _, row := range rows[1:5] {
				fb.subnetsBlocked[row.CIDR] = row.Reason
			}
			s.blocker = fb
			w := postScopedUnban(t, s, "198.51.100.7", tc.scope)
			var result struct {
				Removed    string   `json:"subnet_removed"`
				Kept       string   `json:"subnet_kept"`
				AllRemoved []string `json:"subnets_removed"`
				AllKept    []string `json:"subnets_kept"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(result.AllKept, tc.kept) || !slices.Equal(result.AllRemoved, tc.removed) {
				t.Errorf("subnets kept %v removed %v, want kept %v removed %v", result.AllKept, result.AllRemoved, tc.kept, tc.removed)
			}
			if result.Kept != tc.kept[0] || result.Removed != tc.removed[0] {
				t.Errorf("subnet_kept %q subnet_removed %q, want the first of each list", result.Kept, result.Removed)
			}
			entries := readUIAuditLog(s.cfg.StatePath, 1)
			if len(entries) != 1 || entries[0].Action != "firewall_unban" {
				t.Fatalf("audit = %+v, want one unban entry", entries)
			}
			for _, cidr := range tc.kept {
				if !strings.Contains(entries[0].Details, "kept subnet "+cidr) {
					t.Errorf("audit details %q do not name kept %s", entries[0].Details, cidr)
				}
			}
			for _, cidr := range tc.removed {
				if !strings.Contains(entries[0].Details, "removed subnet "+cidr) {
					t.Errorf("audit details %q do not name removed %s", entries[0].Details, cidr)
				}
			}
			if strings.Contains(entries[0].Details, "removed subnet "+wide) {
				t.Errorf("audit details %q name %s as removed while a kept row holds it", entries[0].Details, wide)
			}
		})
	}
}

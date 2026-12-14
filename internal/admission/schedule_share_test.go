package admission

import (
	"net/netip"
	"testing"
)

// The last reserved pick can spend a range's general share without
// leaving the general lane a turn to release its promises.
func TestRangeShareFullBatchReleasesGeneralHolds(t *testing.T) {
	paid := bytesItem("c1", "c", HistoryQuantum)
	paid.Range = netip.MustParsePrefix("192.0.2.0/24")
	direct := schedItem("direct", "d", ClassC3, SeverityCritical, 0)
	direct.Direct, direct.Range = true, paid.Range
	peer := bytesItem("peer", "b", 1)
	peer.Range = netip.MustParsePrefix("198.51.100.0/24")
	lim := ScheduleLimits{Members: 1, GeneralBytes: HistoryQuantum, Shares: NewRangeShares(32, 0, nil)}
	_, ceiling := mustSchedule(t, []ScheduleItem{paid, challengeItem("free", "a", ClassC2)}, ScheduleState{}, lim)
	if ceiling.GeneralHold == nil || ceiling.GeneralHold.ID != paid.ID {
		t.Fatal("expected a ceiling hold before spending the share")
	}
	lim.General, lim.Reserved = 1, 1
	for name, before := range map[string]ScheduleState{"ceiling": ceiling, "history": heldScope(t)} {
		t.Run(name, func(t *testing.T) {
			items := []ScheduleItem{paid, direct, peer}
			picks, after := mustSchedule(t, items, before, lim)
			if len(picks) != 1 || picks[0].ID != direct.ID || picks[0].Lane != LaneDirect {
				t.Fatalf("reserved pick = %+v", picks)
			}
			if after.GeneralHold != nil || after.Rings[ringC2].Held != "" {
				t.Errorf("spent range kept a hold: %+v", after)
			}
			// When the share reopens, rotation resumes after a. A stale
			// promise to c would give it the next turn ahead of b.
			picks, _ = mustSchedule(t, []ScheduleItem{paid, peer}, after, lim)
			if len(picks) != 1 || picks[0].ID != peer.ID {
				t.Fatalf("after release got %+v, want peer", picks)
			}

			// A full batch alone must not cancel an earned turn.
			room := lim
			room.Shares = NewRangeShares(64, 0, nil)
			_, kept := mustSchedule(t, items, before, room)
			picks, _ = mustSchedule(t, []ScheduleItem{paid, peer}, kept, room)
			if len(picks) != 1 || picks[0].ID != paid.ID {
				t.Fatalf("with share left got %+v, want the saved turn", picks)
			}
		})
	}
}

package state

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// A spray parked at shutdown keeps the addresses it counted and their lines,
// and the queue identity covers them.
func TestPendingFindingsKeepSprayConstituents(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	constituents := []alert.SprayConstituent{
		{Address: "203.0.113.1", LastSeen: at, Observation: alert.Observation{Producer: "exim_log", Stream: "f:1:2:e.0", Cursor: "10", ObservedAt: at}},
		{Address: "203.0.113.2", LastSeen: at.Add(time.Second)},
	}
	spray := alert.Finding{Check: "smtp_subnet_spray", Message: "spray", CIDRs: []string{"203.0.113.0/24"}, SprayConstituents: constituents, Timestamp: at}
	if appendErr := st.AppendPendingFindings([]alert.Finding{spray}); appendErr != nil {
		t.Fatal(appendErr)
	}
	got, err := st.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0].SprayConstituents, constituents) {
		t.Fatalf("replayed %+v, want the constituents", got)
	}
	other := spray
	other.SprayConstituents = []alert.SprayConstituent{{Address: "203.0.113.3", LastSeen: at}}
	if pendingIdentity([]alert.Finding{spray}) == pendingIdentity([]alert.Finding{other}) {
		t.Fatal("queue identity ignores the constituents")
	}
}

func TestPendingSprayKeepsSourcesWithUnencodableTimes(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	at := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	odd := at.In(time.FixedZone("", 24*60*60))
	obs := alert.Observation{Producer: "mail_journal", Stream: "journal", Cursor: "10", ObservedAt: at}
	members := []alert.SprayConstituent{
		{Address: "203.0.113.1", LastSeen: at, Attribution: admission.AttributionPeer,
			Observation: alert.Observation{Producer: "mail_log", Stream: "f:1:2", Cursor: "20", ObservedAt: odd}},
		{Address: "203.0.113.2", LastSeen: odd, Observation: obs},
		{Address: "203.0.113.3", LastSeen: at, Observation: obs},
	}
	original := slices.Clone(members)
	spray := alert.Finding{Check: "mail_subnet_spray", CIDRs: []string{"203.0.113.0/24"}, SprayConstituents: members, Timestamp: at}
	batch := []alert.Finding{spray, {Check: "mail_bruteforce", SourceIP: "192.0.2.1", Timestamp: at}}
	if err = st.AppendPendingFindings(batch); err != nil {
		t.Fatal(err)
	}
	got, err := st.TakePendingFindings()
	if err != nil || len(got) != 2 || got[1].SourceIP != batch[1].SourceIP {
		t.Fatalf("replayed %+v, error %v, want both findings", got, err)
	}
	before := pendingIdentity(batch)
	if !before.valid || before != pendingIdentity(got) {
		t.Fatal("queue identity changed on replay")
	}
	if !slices.Equal(members, original) {
		t.Fatal("parking modified the original spray")
	}
	want := slices.Clone(original)
	want[0].Observation = alert.Observation{Producer: "mail_log"}
	want[1].LastSeen = time.Time{}
	if !slices.Equal(got[0].SprayConstituents, want) {
		t.Fatalf("replayed %+v, want %+v", got[0].SprayConstituents, want)
	}
}

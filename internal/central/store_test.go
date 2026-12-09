package central

import (
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/store"
)

// The daemon keeps the client's state in the state database.
var _ Store = (*store.DB)(nil)

func TestLongOpaqueKeySurvivesRestartAndDiff(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	f := newFakeCentral(t)
	discovery := discoveryFile(discoveryPayload(t0, f.listURL()), "root-a")
	if err := db.UpdateCentralState(store.CentralUpdate{Keys: map[string][]byte{keyDiscovery: discovery}}); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(db, newClock(testNow), f.discoveryURL())
	key := strings.Repeat("x", bolt.MaxKeySize+1)
	digestText := centralproto.StoredEntryKey(key)
	f.setLists(snapshotReply(7, t0, opaqueEntry(key), opaqueEntry(digestText), entry("192.0.2.1", "spam")))
	if _, err := mustNew(t, cfg).pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := mustNew(t, cfg)
	if c.list == nil || !c.list.Entries[key].Opaque {
		t.Fatal("lost opaque entry on restart")
	}
	f.setLists(diffReply(7, 8, nil, []string{key}))
	if _, err := c.pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := mustNew(t, cfg)
	if after.Status().ListVersion != 8 || len(after.list.Entries) != 2 || !after.list.Entries[digestText].Opaque || !after.list.Entries["192.0.2.1"].Acted() {
		t.Fatal("did not persist removal of the opaque entry")
	}
}

func TestNewRestoresOneCommittedVersion(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	address := map[int64]string{7: "192.0.2.7", 8: "192.0.2.8"}
	var updates []store.CentralUpdate
	for version, ip := range address {
		st := newMemStore()
		st.holdList(t, heldList(t, snapshotPayload(int(version), t0, entry(ip, "spam"))))
		updates = append(updates, store.CentralUpdate{Keys: st.vals, ReplaceEntries: true, PutEntries: st.entries})
	}
	if err := db.UpdateCentralState(updates[0]); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	stopped := make(chan error, 1)
	go func() {
		for i := 1; ; i++ {
			select {
			case <-done:
				stopped <- nil
				return
			default:
			}
			if err := db.UpdateCentralState(updates[i%2]); err != nil {
				stopped <- err
				return
			}
		}
	}()
	defer func() {
		close(done)
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()
	cfg := testConfig(db, newClock(testNow), testDiscoveryURL)
	for range 1000 {
		l := mustNew(t, cfg).list
		if l == nil {
			t.Fatal("lost the committed list")
		}
		ip, known := address[l.Version]
		if !known || len(l.Entries) != 1 || l.Entries[ip].Key != ip {
			t.Fatal("restored metadata and entries from different commits")
		}
	}
}

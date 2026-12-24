package store

import (
	"slices"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestUnreadPluginRecordsAreSiteGaps(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const good, broken = "/home/alice/shop", "/home/bob/blog"
	if err := db.SetSitePlugins(good, SitePlugins{Account: "alice"}); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"null", "{"} {
		if err := db.bolt.Update(func(tx *bolt.Tx) error {
			return tx.Bucket([]byte("plugins:sites")).Put([]byte(broken), []byte(data))
		}); err != nil {
			t.Fatal(err)
		}
		got, unread, err := db.ReadSitePlugins()
		if err != nil || len(got) != 1 || got[good].Account != "alice" || !slices.Equal(unread, []string{broken}) {
			t.Fatalf("read %d records, gaps %q, err %v", len(got), unread, err)
		}
	}
}

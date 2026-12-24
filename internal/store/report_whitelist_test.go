package store

import (
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestReadWhitelistReturnsEntriesAndDecodeErrors(t *testing.T) {
	const ip, key = "192.0.2.1", "192.0.2.2"
	for _, tc := range []struct {
		name, row string
		want      []string
	}{
		{"corrupt", "{", []string{ip}},
		{"no address", "{}", []string{ip}},
		{"invalid address", `{"ip":"invalid"}`, []string{ip}},
		{"duplicate of permanent entry", `{"ip":"192.0.2.1","expires_at":"2030-01-01T00:00:00Z"}`, []string{ip}},
		// The whitelist keeps an address it can read, whatever its key says.
		{"address differs from its key", `{"ip":"192.0.2.3","permanent":true}`, []string{ip, "192.0.2.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if err = db.AddWhitelistEntry(ip, time.Time{}, true); err != nil {
				t.Fatal(err)
			}
			if err = db.bolt.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte("threats:whitelist")).Put([]byte(key), []byte(tc.row))
			}); err != nil {
				t.Fatal(err)
			}
			rows, err := db.ReadWhitelist()
			var got []string
			for _, r := range rows {
				got = append(got, r.IP)
				if r.IP == ip && !r.Permanent {
					t.Error("lost the permanent whitelist entry")
				}
			}
			if err == nil || !slices.Equal(got, tc.want) {
				t.Fatalf("read %v, error %v, want %v and an error", got, err, tc.want)
			}
		})
	}
}

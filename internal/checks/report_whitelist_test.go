package checks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/store"
)

func TestReportWhitelistReadStatus(t *testing.T) {
	for _, test := range []struct {
		name  string
		known bool
	}{
		{"missing file", true}, {"unreadable file", false}, {"empty store", true}, {"closed store", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := newTestThreatDB(t)
			withNoStore(t)
			switch test.name {
			case "unreadable file":
				if err := os.Mkdir(filepath.Join(db.dbPath, "whitelist.txt"), 0700); err != nil {
					t.Fatal(err)
				}
			case "empty store", "closed store":
				withTestThreatStore(t)
				if test.name == "closed store" {
					if err := store.Global().Close(); err != nil {
						t.Fatal(err)
					}
				}
			}
			db.loadPersistedWhitelist()
			if listed, known := db.WhitelistStatus("192.0.2.1"); listed || known != test.known {
				t.Fatalf("listed=%v known=%v, want false, %v", listed, known, test.known)
			}
		})
	}
}

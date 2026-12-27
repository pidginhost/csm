package checks

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLookupUserInPlaceRewritePreservesModTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	stamp := time.Unix(100, 0)
	cache := newUIDCache(path)
	for _, name := range []string{"alice", "carol"} {
		if cache.parsed != nil {
			// Let the filesystem advance ctime between the two writes.
			time.Sleep(2 * time.Millisecond)
		}
		if err := os.WriteFile(path, []byte(name+":x:1001:1001::/home/"+name+":/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if got := cache.Lookup(1001); got != name {
			t.Fatalf("uid 1001 = %q, want %q", got, name)
		}
	}
}

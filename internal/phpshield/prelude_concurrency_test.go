package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// PHP reads the list while the daemon changes it.
func TestPreludeListUpdatesAndReadsAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "preludes.json")
	entry := func(i int) PreludeEntry {
		dir := fmt.Sprintf("/home/alice/site%02d", i)
		return PreludeEntry{Dir: dir, Prelude: dir + "/waf.php", Kind: PreludeKindUserINI, FileID: "1:2:3"}
	}
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			err := UpdatePreludeList(path, os.Geteuid(), func(entries []PreludeEntry) []PreludeEntry { return append(entries, entry(i)) })
			if err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			seen := 0
			for range 50 {
				entries, err := readPreludeList(path, os.Geteuid())
				if err != nil && !os.IsNotExist(err) || len(entries) < seen {
					t.Errorf("%d entries after %d, err = %v", len(entries), seen, err)
				}
				seen = len(entries)
			}
		})
	}
	wg.Wait()
	if got := ReadPreludeList(path, os.Geteuid()); len(got) != writers || got[0] != entry(0) {
		t.Errorf("%d entries, want %d", len(got), writers)
	}
}

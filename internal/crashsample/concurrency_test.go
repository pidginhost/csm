package crashsample

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// Several scan workers can crash at the same moment.
func TestSamplesSavedAtOnceStayWithinTheLimit(t *testing.T) {
	store := New(t.TempDir())
	var wg sync.WaitGroup
	for i := range MaxSamples + 10 {
		for range 2 {
			wg.Go(func() {
				content := strings.NewReader("sample")
				if err := store.Save(fmt.Sprintf("sample-%02d", i), []File{{Name: "input", Src: content, Size: content.Size()}}); err != nil {
					t.Error(err)
				}
			})
		}
	}
	wg.Wait()
	root, err := store.openDir(false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	names, err := dir.Readdirnames(-1)
	if err != nil || len(names) != MaxSamples {
		t.Errorf("%d samples, want %d, err = %v", len(names), MaxSamples, err)
	}
	for _, name := range names {
		if strings.HasPrefix(name, tmpPrefix) {
			t.Errorf("unfinished sample %q is left", name)
		}
	}
}

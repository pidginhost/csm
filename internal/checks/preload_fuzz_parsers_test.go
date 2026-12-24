package checks

import (
	"slices"
	"testing"
)

func FuzzPreloadEntries(f *testing.F) {
	f.Add([]byte("/a.so:/b.so\t/a.so # comment\n/c.so\n"))
	f.Add([]byte("/a.so\x00/b.so\xff\n# /c.so"))
	f.Add([]byte(" \n\t"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > preloadSizeLimit {
			return
		}
		names := preloadEntries(data)
		encoded := encodedPreloadNames(names)
		if !decodePreloadNames(encoded) || !slices.Equal(encoded, names) {
			t.Fatal("the recorded set lost a name")
		}
		if len(names) == 0 {
			return
		}
		kept := withoutPreloadEntries(data, names[:1])
		if !slices.Equal(preloadEntries(kept), names[1:]) {
			t.Fatal("removing one entry changed another")
		}
	})
}

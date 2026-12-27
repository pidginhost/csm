package phar

import (
	"bytes"
	"testing"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

func FuzzSplit(f *testing.F) {
	members := []phartest.Member{{Name: "a.php", Data: "<?php echo 1;"}, {Name: "b", Data: "bbbbbbbbbbbb", Gzip: true}}
	f.Add(phartest.Archive{Members: members, Alias: "a", Meta: "m"}.Bytes())
	f.Add(phartest.Archive{Members: members, Unsigned: true}.Bytes())
	f.Add(phartest.Archive{Members: members, CountDelta: 1}.Bytes())
	f.Add([]byte("<?php /*__HALT_COMPILER();*/ __HALT_COMPILER();"))
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		parts, ok := Split(data)
		if !bytes.Equal(before, data) {
			t.Fatal("the input was changed")
		}
		if !ok {
			if parts != nil {
				t.Fatalf("%d parts of a refused archive", len(parts))
			}
			return
		}
		checkCovers(t, data, parts)
		unpacked := 0
		for _, p := range parts {
			unpacked += len(p.Unpacked)
			_ = p.Content(data)
		}
		if unpacked > MaxUnpacked || len(parts) > MaxMembers+3 {
			t.Fatalf("%d parts unpack to %d bytes", len(parts), unpacked)
		}
	})
}

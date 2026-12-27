package phar

import (
	"bytes"
	"testing"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

func FuzzSplit(f *testing.F) {
	members := []phartest.Member{{Name: "a.php", Data: "<?php echo 1;"}, {Name: "b", Data: "bbbbbbbbbbbb", Gzip: true}}
	f.Add(phartest.Vendored(false))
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
		for _, lib := range independentLibraries(data, parts) {
			if lib.Unpacked != nil || lib.MemberName() == "" || !bytes.HasPrefix(lib.Content(data), []byte("<?php")) {
				t.Fatalf("invalid independent library %q", lib.Label)
			}
		}
		unpacked := 0
		for _, p := range parts {
			if !ValidLabel(p.Label) {
				t.Fatalf("invalid label %q", p.Label)
			}
			unpacked += len(p.Unpacked)
			_ = p.Content(data)
		}
		if unpacked > MaxUnpacked || len(parts) > MaxMembers+3 {
			t.Fatalf("%d parts unpack to %d bytes", len(parts), unpacked)
		}
	})
}
